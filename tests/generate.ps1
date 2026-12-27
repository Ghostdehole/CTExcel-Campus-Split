#requires -Version 5.1
# Run the real entry point in an isolated child process. -Root supplies optional
# extra bundle data only. Scripts always come from this checkout.
[CmdletBinding()]
param([string]$Root)
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$utf8 = [Text.UTF8Encoding]::new($false)
$scriptEncoding = [Text.UTF8Encoding]::new($true)
$hostName = if ($PSVersionTable.PSVersion.Major -eq 5) { 'powershell.exe' }
            elseif ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) { 'pwsh.exe' }
            else { 'pwsh' }
$hostPath = Join-Path $PSHOME $hostName
$parent = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$leaf = 'ctexcel-entry-' + [guid]::NewGuid().ToString('N')
$work = [IO.Path]::Combine($parent,$leaf)
$cache = [IO.Path]::Combine($work,'scratch')
$data = [IO.Path]::Combine($work,'data')
$apps = [IO.Path]::Combine($work,'apps')
$dest = [IO.Path]::Combine($work,'[test] 配置')
$target = [IO.Path]::Combine($dest,'chosen.yml')
$default = [IO.Path]::Combine($work,'Dual-Uplink-Fixture-PC.yaml')
$personal = [IO.Path]::Combine($work,'Choices.txt')
$called = [IO.Path]::Combine($work,'core-called.txt')
$requested = [IO.Path]::Combine($work,'requested.txt')
$checks = 0

function Assert-Entry($Condition, [string]$Reason) {
    if (-not $Condition) { throw "$caseName - $Reason" }
    $script:checks++
}

function Invoke-Entry([string]$Scenario, [hashtable]$Options, [string]$Core='ok', [string]$ErrorPattern='') {
    $caseName = "$Scenario / $Core / $($Options.Keys -join ',')"
    foreach ($trace in $called,$requested) { if ([IO.File]::Exists($trace)) { [IO.File]::Delete($trace) } }
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $hostPath
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.WorkingDirectory = $work
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $start.StandardOutputEncoding = $utf8
    $start.StandardErrorEncoding = $utf8
    foreach ($key in 'ProgramFiles','ProgramFiles(x86)','LOCALAPPDATA') { $start.EnvironmentVariables[$key] = $apps }
    foreach ($key in 'TEMP','TMP','TMPDIR') { $start.EnvironmentVariables[$key] = $cache }
    $start.EnvironmentVariables['COMPUTERNAME'] = 'Fixture-PC'
    $start.EnvironmentVariables['CTEXCEL_LINKS'] = $Scenario
    $start.EnvironmentVariables['CTEXCEL_CORE'] = $Core
    $start.EnvironmentVariables['CTEXCEL_PARAMETERS'] = ConvertTo-Json -InputObject $Options -Compress
    $child = @'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$ErrorActionPreference = 'Stop'
$params = @{}
foreach ($p in (ConvertFrom-Json $env:CTEXCEL_PARAMETERS).PSObject.Properties) { $params[$p.Name] = $p.Value }
& .\Generate.ps1 @params
exit $LASTEXITCODE
'@
    $start.Arguments = '-NoLogo -NonInteractive -NoProfile -ExecutionPolicy Bypass -EncodedCommand ' +
        [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($child))
    $process = [Diagnostics.Process]::Start($start)
    try {
        $out = $process.StandardOutput.ReadToEndAsync()
        $err = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit(90000)) { $process.Kill(); throw "$caseName timed out" }
        $text = $out.Result + $err.Result
        if ($ErrorPattern) {
            Assert-Entry ($process.ExitCode -ne 0 -and $text -match $ErrorPattern) "Expected $ErrorPattern. $text"
        } else {
            Assert-Entry ($process.ExitCode -eq 0) "Exit $($process.ExitCode). $text"
        }
    } finally { $process.Dispose() }
    Assert-Entry ([IO.File]::Exists($called) -eq ($Core -notin 'none','unused')) 'Unexpected core invocation or missing check'
    Assert-Entry ([IO.File]::Exists($requested) -eq [bool]$Options.UpdateRules) 'Only an explicit update should request the release'
    Assert-Entry (-not [IO.Directory]::GetFileSystemEntries($cache).Count) 'Temporary core data remained'
    foreach ($dir in $work,$dest) {
        Assert-Entry (-not [IO.Directory]::GetFiles($dir,'.Dual-Uplink-*').Count) 'Staging file remained'
        Assert-Entry (-not [IO.Directory]::GetFiles($dir,'*.tmp').Count) 'Temporary file remained'
    }
}

# The working copy of Snapshot.ps1 appends these test-only OS boundaries.
# The selector, metadata verification, Choices.ps1, renderer and writer are real.
$stubs = @'
function Invoke-CTExcelRequest {
    [IO.File]::WriteAllText([IO.Path]::Combine($PSScriptRoot,'requested.txt'),'offline')
    throw 'Network is disabled in the entry test.'
}
function Join-Path([string]$Path,[string]$ChildPath) {
    if ($ChildPath -like '*verge-mihomo.exe') {
        if ($env:CTEXCEL_CORE -eq 'none') { return [IO.Path]::Combine($PSScriptRoot,'absent.exe') }
        return [IO.Path]::Combine($PSScriptRoot,'fixture-core.ps1')
    }
    Microsoft.PowerShell.Management\Join-Path -Path $Path -ChildPath $ChildPath
}
function Get-PortableNetworkFacts([string]$CampusInterfaceAlias,[string]$RoamingInterfaceAlias) {
    function New-Link($Name,$Index,$Type,$Net) {
        [pscustomobject]@{
            alias=$Name; index=$Index; index6=$Index; type=$Type; isPhysical=$true; canSelectManually=$true
            ipv4Addresses=@("$Net.10"); ipv4Gateways=@("$Net.1"); hasIPv4InternetRoute=$true
            globalIPv6Addresses=@(); ipv6Gateways=@(); hasIPv6InternetRoute=$false
            localSubnets=@("$Net.0/24"); dns=@("$Net.53")
        }
    }
    $lan = New-Link 'Campus' 11 ethernet '10.90.1'
    $hot = New-Link 'Hotspot' 22 wifi '192.0.2'
    $links = @($lan,$hot)
    switch ($env:CTEXCEL_LINKS) {
        'single' { $links = @($lan) }
        'offline' { $hot.hasIPv4InternetRoute = $false }
        'unknown' { $hot.hasIPv4InternetRoute = $null }
        'unidentified' { $hot.isPhysical = $false }
        'virtual' { $hot | Add-Member NoteProperty isVirtual $true }
        'missingGateway' { $hot.ipv4Gateways = @() }
        'multiple' { $links += New-Link 'Second Wi-Fi' 23 wifi '198.51.100' }
        'extraLan' { $links += New-Link 'USB' 12 ethernet '10.90.2' }
    }
    $pair = Select-PortableUplinks $links $CampusInterfaceAlias $RoamingInterfaceAlias
    [pscustomobject]@{ campus=$pair.campus; roaming=$pair.roaming; interfaces=$links; localSubnets=@($links.localSubnets) }
}
'@

$fakeCore = @'
param([switch]$t, [string]$d, [string]$f)
if (-not $t -or -not [IO.File]::Exists($f) -or -not [IO.Directory]::Exists($d)) { exit 8 }
[IO.File]::WriteAllText([IO.Path]::Combine($PSScriptRoot,'core-called.txt'), 'checked')
[IO.File]::WriteAllText([IO.Path]::Combine($d,'cache.db'), 'test')
[IO.File]::WriteAllText([IO.Path]::Combine($d,'probe.tmp'), 'test')
switch ($env:CTEXCEL_CORE) {
    'tamper' { [IO.File]::AppendAllText($f,'# changed during verification'); exit 0 }
    'race' {
        [IO.File]::WriteAllText([IO.Path]::Combine($PSScriptRoot,'[test] 配置','chosen.yml'),'# edited by user')
        exit 0
    }
    'reject' { exit 2 }
    'parse' { Write-Output 'parse classical rule'; exit 0 }
    'skip' { Write-Output 'skip invalid domain from rule provider'; exit 0 }
}
exit 0
'@

function Write-TestBundle {
    $text = @'
# CTExcel Campus Split
# Ghostdehole/routing-rules rules-202612252203-665b44bf4f3f
proxies:
# @interfaces@
tun:
  route-exclude-address:
# @exclude@
dns:
  default-nameserver:
# @bootstrap@
  fake-ip-filter:
    - MATCH,fake-ip
  nameserver-policy:
    'rule-set:local': &campus_internal
# @campus_internal@
    'rule-set:cn': &campus_public
# @campus_public@
    'rule-set:world': &roaming
# @roaming@
    'rule-set:demo': *roaming

sniffer:
# @skip@
  sniff:
    TLS:
      ports: [443]
    QUIC:
      ports: [443]
rules:
# @local@
  - RULE-SET,local,校园网内网
  - RULE-SET,cn,校园网
  - RULE-SET,world,CTExcel热点
  - RULE-SET,demo,CTExcel热点
# @unsupported@
  # 未知域名最后才按真实 IP 判断归属。
  - MATCH,CTExcel热点
rule-providers:
'@
    $text = $text.Replace([string][char]13,'') + [char]10
    foreach ($provider in 'local','cn','world','demo','unused') {
        $text += (@("  ${provider}:",'    type: inline','    behavior: domain','    payload:',"      - '$provider.invalid'") -join [char]10) + [char]10
        if ($provider -eq 'local') { $text += '# ' + ('x' * 1MB) + [char]10 }
    }
    $release = '202612252203-665b44bf4f3f'
    $templatePath = Join-Path $data 'rules.template'
    [IO.File]::WriteAllText($templatePath, $text, $utf8)
    $info = @{
        schema=1; format='ctexcel-inline-v1'; release="split-$release-r1"
        upstream=@{
            repo='Ghostdehole/routing-rules'; tag="rules-$release"; published_at='2026-12-26T13:09:34Z'
            release_id=60; commit='a'*40; sha256=@{ SHA256SUMS='665b44bf4f3f'+('b'*52); 'release.json'='c'*64 }
        }
        template=@{ bytes=[IO.FileInfo]::new($templatePath).Length; sha256=(Get-FileHash -LiteralPath $templatePath).Hash.ToLowerInvariant() }
        selection=@{
            plan=@(@{provider='local';route='校园网内网'},@{provider='cn';route='校园网'},
                   @{provider='world';route='CTExcel热点'},@{provider='demo';route='CTExcel热点'})
            options=@(@{id='demo'; parts=@('demo'); via=@('campus','hotspot','reject'); current='hotspot'})
            ip=@(); exclusive=@()
        }
    }
    [IO.File]::WriteAllText((Join-Path $data 'sources.json'),(ConvertTo-Json $info -Depth 8),$utf8)
}

try {
    foreach ($dir in $work,$cache,$data,$apps,$dest) { [void][IO.Directory]::CreateDirectory($dir) }
    $entry = [IO.File]::ReadAllText((Join-Path $repo 'Generate.ps1'))
    $loader = $entry.IndexOf(". (Join-Path `$PSScriptRoot 'Snapshot.ps1')", [StringComparison]::Ordinal)
    if ($loader -lt 0 -or $entry.IndexOf('$facts = Get-PortableNetworkFacts @options') -lt $loader) {
        throw 'Check the test boundaries before running changed network discovery.'
    }
    foreach ($file in 'Generate.ps1','Choices.ps1') {
        [IO.File]::Copy((Join-Path $repo $file), (Join-Path $work $file))
    }
    $snapshot = [IO.File]::ReadAllText((Join-Path $repo 'Snapshot.ps1'))
    [IO.File]::WriteAllText((Join-Path $work 'Snapshot.ps1'),$snapshot + [char]10 + $stubs,$scriptEncoding)
    [IO.File]::WriteAllText((Join-Path $work 'fixture-core.ps1'),$fakeCore,$scriptEncoding)
    $caseName = 'Offline setup'
    [IO.File]::WriteAllText($personal,'demo=campus',$utf8)
    Invoke-Entry 'paired' @{} unused 'Update-Rules\.cmd'
    Invoke-Entry 'offline' @{FindRule='demo'} unused 'Update-Rules\.cmd'
    Write-TestBundle
    Invoke-Entry 'offline' @{UpdateRules=$true} unused
    Invoke-Entry 'offline' @{FindRule='demo'} unused
    Assert-Entry ([IO.File]::ReadAllText($personal) -ceq 'demo=campus') 'Update or search modified Choices.txt'
    Assert-Entry (-not [IO.File]::Exists($default)) 'Update or search generated a profile'
    [IO.File]::Delete($personal)

    $caseName = 'Link checks'
    foreach ($scenario in 'single','offline','unknown','unidentified','virtual','multiple','extraLan') {
        Invoke-Entry $scenario @{} unused '-(Campus|Roaming)InterfaceAlias'
        Assert-Entry (-not [IO.File]::Exists($default)) "Unexpected profile for $scenario"
    }
    Invoke-Entry 'missingGateway' @{} unused '路由'
    Invoke-Entry 'multiple' @{RoamingInterfaceAlias='Missing'} unused '不可用'
    Invoke-Entry 'paired' @{CampusInterfaceAlias='Campus';RoamingInterfaceAlias='Campus'} unused '不同'
    Invoke-Entry 'paired' @{CheckLinks=$true} unused
    Assert-Entry (-not [IO.File]::Exists($default)) 'Link check wrote a profile'
    Invoke-Entry 'multiple' @{RoamingInterfaceAlias='Second Wi-Fi'} ok
    $profile = [IO.File]::ReadAllText($default)
    Assert-Entry ($profile.Contains("interface-name: 'Second Wi-Fi'") -and -not $profile.Contains("interface-name: 'Hotspot'")) 'Ignored explicit Wi-Fi selection'

    $caseName = 'Output policy'
    $path = @{OutputPath=$target}
    $other = '# unrelated profile' + [char]10 + 'mode: direct'
    [IO.File]::WriteAllText($target,$other,$utf8)
    Invoke-Entry 'paired' $path unused '其他配置'
    Assert-Entry ([IO.File]::ReadAllText($target) -ceq $other) 'Third-party profile modified'
    $lookalike = '# ctexcel windows portable profile' + [char]10 + 'mode: direct'
    [IO.File]::WriteAllText($target,$lookalike,$utf8)
    Invoke-Entry 'paired' $path unused '其他配置'
    Assert-Entry ([IO.File]::ReadAllText($target) -ceq $lookalike) 'Accepted a lookalike ownership marker'
    Invoke-Entry 'paired' @{OutputPath=($target+'.txt')} unused '扩展名'
    Assert-Entry (-not [IO.File]::Exists($target+'.txt')) 'Wrong extension created'
    $missing = [IO.Path]::Combine($dest,'absent','profile.yaml')
    Invoke-Entry 'paired' @{OutputPath=$missing} unused '目录不存在'
    Assert-Entry (-not [IO.Directory]::Exists([IO.Path]::GetDirectoryName($missing))) 'Unexpected output directory created'
    [IO.File]::Delete($target)

    $caseName = 'Choices and safe replacement'
    $choiceText = "# personal preference" + [char]10 + 'demo=campus'
    [IO.File]::WriteAllText($personal,$choiceText,$utf8)
    Invoke-Entry 'paired' $path ok
    $first = [IO.File]::ReadAllText($target)
    Assert-Entry ($first.StartsWith('# CTExcel Windows portable profile') -and $first.Contains('RULE-SET,demo,校园网')) 'Choices.txt missing from output'
    Assert-Entry ($first.Contains("'rule-set:demo': *campus_public") -and $first.Contains('  unused:')) 'Choice DNS or full provider library lost'
    Invoke-Entry 'paired' @{OutputPath=$target;Rules='demo=reject';ActiveOnly=$true} ok
    $new = [IO.File]::ReadAllText($target)
    Assert-Entry ($new.Contains('RULE-SET,demo,REJECT') -and -not $new.Contains('  unused:')) 'Explicit choice or active-only mode ignored'
    Assert-Entry ([IO.File]::ReadAllText($personal) -ceq $choiceText) 'Modified personal preferences'
    $original = (Get-FileHash -LiteralPath $target).Hash
    foreach ($mode in 'reject','parse','skip') {
        Invoke-Entry 'paired' $path $mode '内核未通过'
        Assert-Entry ((Get-FileHash -LiteralPath $target).Hash -eq $original) "Failure $mode replaced the last working profile"
    }
    Invoke-Entry 'paired' $path tamper '候选文件发生变化'
    Assert-Entry ((Get-FileHash -LiteralPath $target).Hash -eq $original) 'Tampered candidate reached the profile'
    Invoke-Entry 'paired' $path race '原配置发生变化'
    Assert-Entry ([IO.File]::ReadAllText($target) -ceq '# edited by user') 'Overwrote a concurrent third-party edit'
    [IO.File]::WriteAllText($target,$new,$utf8)
    [IO.File]::WriteAllText($personal,'missing=hotspot',$utf8)
    Invoke-Entry 'paired' $path unused '找不到或不允许'
    [IO.File]::WriteAllText($personal,('x' * (512KB+1)),$utf8)
    Invoke-Entry 'paired' $path unused '超过允许'
    Assert-Entry ((Get-FileHash -LiteralPath $target).Hash -eq $original) 'Invalid preferences changed output'
    [IO.File]::Delete($personal)
    Invoke-Entry 'paired' $path none
    Assert-Entry ([IO.File]::ReadAllText($target).Contains('RULE-SET,demo,CTExcel热点')) 'Could not replace an owned profile without the optional core'

    if ($Root) {
        $caseName = 'External data smoke test'
        foreach ($file in 'rules.template','sources.json') {
            [IO.File]::Copy((Join-Path (Join-Path $Root 'data') $file),(Join-Path $data $file),$true)
        }
        $selection = (ConvertFrom-Json ([IO.File]::ReadAllText((Join-Path $data 'sources.json')))).selection
        $item = $selection.options | Where-Object {
            $_.current -eq 'hotspot' -and $_.via -contains 'campus' -and $_.parts.Count -eq 1 -and
                -not $_.anchor -and $_.parts[0] -notin $selection.ip
        } | Select-Object -First 1
        Assert-Entry ($null -ne $item) 'Expected one editable domain provider'
        [IO.File]::WriteAllText($personal,($item.id + '=campus'),$utf8)
        Invoke-Entry 'paired' @{OutputPath=$target;ActiveOnly=$true} ok
        Assert-Entry ([IO.File]::ReadAllText($target).Contains("RULE-SET,$($item.parts[0]),校园网")) 'External rule did not follow Choices.txt'
    }
} finally {
    if ([IO.Directory]::Exists($work)) {
        $actual = (Get-Item -LiteralPath $work -Force).FullName
        if ($actual -cne [IO.Path]::Combine($parent,$leaf) -or $leaf -cnotmatch '^ctexcel-entry-[a-f0-9]{32}$' -or
            ([IO.File]::GetAttributes($actual) -band [IO.FileAttributes]::ReparsePoint)) { throw 'Refusing to clean an unexpected directory.' }
        [IO.Directory]::Delete($actual,$true)
    }
}
Write-Output "generate: $checks checks passed (PowerShell $($PSVersionTable.PSVersion))"
