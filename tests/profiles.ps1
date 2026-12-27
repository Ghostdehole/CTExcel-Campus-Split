#requires -Version 5.1
# Only synthetic links. No adapters, subscriptions or live proxy services are used.
[CmdletBinding()]
param(
    [string]$CorePath,
    [string]$TemplatePath,
    [string]$ScratchRoot = [IO.Path]::GetTempPath(),
    # Large optional archives need one complete parser run, not nine duplicate copies.
    [switch]$SmokeOnly
)
$ErrorActionPreference = 'Stop'
if (-not $TemplatePath) { $TemplatePath = Join-Path $PSScriptRoot '..\data\rules.template' }

# Do not execute the generator entry point, including its local network discovery.
$tokens = $parseErrors = $null
$generator = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\Generate.ps1')).Path
$syntax = [Management.Automation.Language.Parser]::ParseFile($generator, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors) { throw ($parseErrors -join [Environment]::NewLine) }
foreach ($definition in $syntax.EndBlock.Statements) {
    if ($definition -is [Management.Automation.Language.FunctionDefinitionAst]) {
        . ([scriptblock]::Create($definition.Extent.Text))
    }
}

function Assert-SplitProfile([bool]$Condition, [string]$Reason) {
    if (-not $Condition) { throw "$caseName - $Reason" }
}

function Assert-SplitRejection([scriptblock]$Action, [string]$Pattern) {
    try { $null = & $Action }
    catch {
        if ($_.Exception.Message -notmatch $Pattern) { throw }
        return
    }
    throw "$caseName - expected rejection matching $Pattern"
}

function Find-SplitCore {
    $roots = @($env:ProgramFiles, [Environment]::GetEnvironmentVariable('ProgramFiles(x86)'), $env:LOCALAPPDATA)
    foreach ($root in $roots) {
        if (-not $root) { continue }
        foreach ($file in 'Clash Verge\verge-mihomo.exe','Programs\Clash Verge\verge-mihomo.exe') {
            $path = Join-Path $root $file
            if ([IO.File]::Exists($path)) { return $path }
        }
    }
    throw 'Pass -CorePath pointing to the Mihomo executable.'
}

function New-SplitAdapter([bool]$Campus, [string]$Family) {
    $v4 = $Family -ne '6'
    $v6 = $Family -ne '4'
    if ($Campus) {
        $name = '有线 ''A'' $1 # [test]'
        $idx = 11
        $kind = 'ethernet'
        $ip4 = '10.33.4.70'
        $gw4 = '10.33.4.1'
        $net4 = '10.33.4.0/25'
        $ns4 = '10.33.4.53'
        $ns6 = 'fd12:34:56::53'
    } else {
        $name = 'CT ''R'' $&: 热点'
        $idx = 21
        $kind = 'wifi'
        $ip4 = '172.20.10.3'
        $gw4 = '172.20.10.1'
        $net4 = '172.20.10.0/28'
        $ns4 = '172.20.10.1'
        $ns6 = 'fe80::2%21'
    }
    $prefix6 = '2001:db8:' + $idx + '::'
    $dns4 = @(if ($v4) { $ns4 })
    $dns6 = @(if ($v6) { $ns6 })
    [pscustomobject]@{
        alias=$name; index=$idx; index6=$idx; type=$kind; isPhysical=$true; canSelectManually=$true
        hasIPv4InternetRoute=$v4; hasIPv6InternetRoute=$v6
        ipv4Address=$(if ($v4) { $ip4 }); gateway=$(if ($v4) { $gw4 })
        ipv4Addresses=@(if ($v4) { $ip4 }); ipv4Gateways=@(if ($v4) { $gw4 })
        globalIPv6Addresses=@(if ($v6) { $prefix6 + '17' })
        ipv6Gateways=@(if ($v6) { 'fe80::1%' + $idx })
        dns4=$dns4; dns6=$dns6; dns=@($dns4 + $dns6)
        localSubnets=@(if ($v4) { $net4 }; if ($v6) { $prefix6 + '/64' })
    }
}

function New-SplitFacts([string]$Campus = '46', [string]$Roaming = '46') {
    $left = New-SplitAdapter $true $Campus
    $right = New-SplitAdapter $false $Roaming
    [pscustomobject]@{
        campus=$left; roaming=$right; interfaces=@($left, $right)
        localSubnets=@($left.localSubnets + $right.localSubnets + @('192.168.250.0/24','fd00:44:55::/64'))
    }
}

function Set-SplitCampusDns($Facts, [string[]]$Entries) {
    $Facts.campus.dns = @($Entries)
    $Facts.campus.dns4 = @($Entries | Where-Object { $_ -notmatch ':' })
    $Facts.campus.dns6 = @($Entries | Where-Object { $_ -match ':' })
}

function Get-SplitSection([string]$Text, [string]$Pattern) {
    $found = [regex]::Matches($Text, '(?ms)' + $Pattern)
    Assert-SplitProfile ($found.Count -eq 1) "Missing or duplicate section $Pattern"
    return $found[0].Value
}

function Get-SplitBody([string]$Document) {
    $size = $template.Length - $boundary - 1
    $at = $Document.Length - $size
    Assert-SplitProfile ($at -gt 0 -and [string]::CompareOrdinal($Document, $at, $template, ($boundary + 1), $size) -eq 0) 'Inline payload changed'
    return $Document.Substring(0, $at).Replace("`r`n", "`n")
}

function Test-SplitProxy([string]$Text, [string]$Name, [string]$ExpectedAlias, [string]$Family) {
    $section = Get-SplitSection $Text ("^  - name: " + $Name + "\n(?:    [^\n]*\n)+")
    $escapedName = "'" + $ExpectedAlias.Replace("'", "''") + "'"
    Assert-SplitProfile ($section.Contains("    interface-name: $escapedName`n")) "$Name interface alias"
    Assert-SplitProfile ($section.Contains("    type: direct`n")) "$Name transport"
    $versions = [regex]::Matches($section, '(?m)^    ip-version: ([^\n]+)$')
    if ($Family -eq '46') {
        Assert-SplitProfile ($versions.Count -eq 0) "$Name dual-stack restricted"
    } else {
        Assert-SplitProfile ($versions.Count -eq 1 -and $versions[0].Groups[1].Value -eq "ipv$Family") "$Name IPv$Family restriction"
    }
}

function Test-SplitDns([string]$Text, [string]$Anchor, [string]$Label, [string]$Family) {
    $block = Get-SplitSection $Text ("^ +[^\n]+&" + $Anchor + "\n(?: +\- [^\n]+\n)+")
    $servers = [regex]::Matches($block, "(?m)^ +- '([^'`n]+)'$")
    Assert-SplitProfile ($servers.Count -gt 0) "$Anchor resolvers"
    foreach ($server in $servers) {
        $entry = $server.Groups[1].Value
        Assert-SplitProfile ($entry -match ("#" + $Label + '(?:&|$)')) "$Anchor detour"
        if ($Family -eq '4') {
            Assert-SplitProfile ($entry -notmatch '\[') "$Anchor unreachable IPv6 resolver"
        } elseif ($Family -eq '6') {
            Assert-SplitProfile ($entry -match '://\[[0-9a-f:]+(?:%25\d+)?\]') "$Anchor unreachable IPv4 resolver"
        }
        $limit = $Anchor -in 'roaming','campus_public'
        Assert-SplitProfile ($entry.Contains('&disable-ipv6=true') -eq ($limit -and $Family -eq '4')) "$Anchor AAAA policy"
        Assert-SplitProfile ($entry.Contains('&disable-ipv4=true') -eq ($limit -and $Family -eq '6')) "$Anchor A policy"
    }
}

function Test-SplitMatrix([string]$Body, $Facts, [string]$Left, [string]$Right) {
    foreach ($setting in 'mode: rule','allow-lan: false','ipv6: true','  ipv6: true','  enhanced-mode: fake-ip') {
        Assert-SplitProfile ($Body.Contains("`n$setting`n")) "Missing profile setting $setting"
    }
    Assert-SplitProfile ($Body -notmatch '(?m)^# @[\w-]+@') 'Unresolved template placeholders'
    Test-SplitProxy $Body '校园网' $Facts.campus.alias $Left
    Test-SplitProxy $Body 'CTExcel热点' $Facts.roaming.alias $Right
    Test-SplitProxy $Body '校园网内网' $Facts.campus.alias '46'
    Test-SplitProxy $Body 'CTExcel热点本地' $Facts.roaming.alias '46'
    Test-SplitDns $Body 'campus_internal' '校园网内网' '46'
    Test-SplitDns $Body 'campus_public' '校园网' $Left
    Test-SplitDns $Body 'bootstrap' 'CTExcel热点' $Right
    Test-SplitDns $Body 'roaming' 'CTExcel热点' $Right
    Assert-SplitProfile ($Body.Contains("  nameserver: &bootstrap`n")) 'Missing unfiltered bootstrap'
    $tun = Get-SplitSection $Body '^tun:\n.*?(?=^dns:)'
    $sniff = Get-SplitSection $Body '^sniffer:\n.*?(?=^rules:)'
    $exclude = Get-SplitSection $tun '^  route-exclude-address:\n(?:    - [^\n]+\n)+'
    $routes = Get-SplitSection $Body '^rules:\n.*?(?=^rule-providers:|\z)'
    $single = $Left -ne '46' -or $Right -ne '46'
    foreach ($line in '  enable: true','  auto-route: true','  strict-route: true','  auto-detect-interface: false','    - any:53','    - tcp://any:53') {
        Assert-SplitProfile ($tun.Contains($line + "`n")) "TUN setting $line"
    }
    foreach ($line in '  enable: true','  parse-pure-ip: true','  override-destination: false') {
        Assert-SplitProfile ($sniff.Contains($line + "`n")) "sniffer setting $line"
    }
    foreach ($protocol in 'TLS','QUIC') {
        $section = Get-SplitSection $sniff ("^    " + $protocol + ":\n(?:      [^\n]+\n)+")
        Assert-SplitProfile ($section -match 'ports: \[443,\s*8443\]') "$protocol ports"
        Assert-SplitProfile ($section.Contains('override-destination: true') -eq $single) "$protocol override"
    }
    $http = Get-SplitSection $sniff '^    HTTP:\n(?:      [^\n]+\n)+'
    Assert-SplitProfile (-not $http.Contains('override-destination: true')) 'Unexpected HTTP override'
    if ($single) {
        $skip = Get-SplitSection $sniff '^  skip-dst-address:\n(?:    - [^\n]+\n)+'
        Assert-SplitProfile ($skip.Contains("'rule-set:$privateSet'")) 'Campus private destinations exposed to sniffing'
        foreach ($group in 'dns-cn-v4','dns-cn-v6','dns-roaming-v4','dns-roaming-v6','pfwechat-v4','education-direct-v4','education-direct-v6') {
            if ($routes.Contains("  - RULE-SET,$group,")) {
                Assert-SplitProfile ($skip.Contains("'rule-set:$group'")) "Protected IP exposed to sniffing $group"
            }
        }
    }
    $bound = @($Facts.campus.localSubnets + $Facts.roaming.localSubnets)
    $privateOnly = @($bound | Where-Object { $_ -like '10.*' -or $_ -like '172.20.*' })
    foreach ($cidr in ($privateOnly + @('127.0.0.0/8','::1/128','fe80::/10'))) {
        $line = "    - $cidr`n"
        Assert-SplitProfile ($exclude.Contains($line)) "Missing route exclusion $cidr"
        if ($single) { Assert-SplitProfile ($skip.Contains($line)) "Missing sniff exclusion $cidr" }
    }
    foreach ($cidr in $Facts.localSubnets) {
        if ($cidr -notin $privateOnly) { Assert-SplitProfile (-not $exclude.Contains($cidr)) "Unexpected TUN bypass $cidr" }
        if ($cidr -notin $bound) {
            Assert-SplitProfile (-not $routes.Contains($cidr)) "Unrelated adapter became a route $cidr"
            continue
        }
        $owner = if ($cidr -in $Facts.campus.localSubnets) {'校园网内网'} elseif ($cidr -in $Facts.roaming.localSubnets) {'CTExcel热点本地'} else {'DIRECT'}
        $type = if ($cidr.Contains(':')) { 'IP-CIDR6' } else { 'IP-CIDR' }
        $position = $routes.IndexOf("$type,$cidr,$owner,no-resolve", [StringComparison]::Ordinal)
        Assert-SplitProfile ($position -ge 0 -and $position -lt $routes.IndexOf('RULE-SET,')) "Subnet priority $cidr"
    }
    # Reject unsupported literal IPs only. A resolved hostname may be redialled on the chosen family.
    $actualAddresses = [regex]::Matches($routes, '(?m)^  - RULE-SET,[\w.-]+-v[46],[^\n]+$')
    Assert-SplitProfile ($actualAddresses.Count -eq $publicAddresses.Count) 'Changed IP row count'
    $privateAt = $routes.IndexOf("  - RULE-SET,$privateSet,校园网内网,no-resolve`n", [StringComparison]::Ordinal)
    Assert-SplitProfile ($privateAt -ge 0 -and $privateAt -lt $actualAddresses[0].Index) 'Private IP priority'
    $firstPortAt = $routes.IndexOf('DST-PORT,', [StringComparison]::Ordinal)
    $lastLiteral = -1
    for ($n = 0; $n -lt $publicAddresses.Count; $n++) {
        $row = $publicAddresses[$n]
        $key = $row.Groups[1].Value
        $version = $row.Groups[2].Value
        $target = $row.Groups[3].Value
        $available = if ($target -eq '校园网') { $Left } else { $Right }
        if ($row.Groups[4].Success -and -not $available.Contains($version)) { $target = 'REJECT' }
        $mode = $row.Groups[4].Value
        Assert-SplitProfile ($actualAddresses[$n].Value -ceq "  - RULE-SET,$key,$target$mode") "$key address exit or order"
        if ($mode -and $key -match '^dns-(cn|roaming)-v[46]$') {
            Assert-SplitProfile ($actualAddresses[$n].Index -lt $firstPortAt) "$key priority over port routing"
        }
        if ($mode) { $lastLiteral = $actualAddresses[$n].Index }
    }
    $resolveAt = $routes.IndexOf("  - RULE-SET,$privateSet,校园网内网`n", [StringComparison]::Ordinal)
    Assert-SplitProfile ($lastLiteral -gt 0 -and $resolveAt -gt $lastLiteral) 'Lookup before literal IP rules'
    # No-resolve rules cannot catch an unknown name that resolves into a
    # connected subnet. The lookup pass must precede the wider private set.
    $endOfMain = [Math]::Max($lastLiteral, $routes.LastIndexOf('DST-PORT,'))
    foreach ($cidr in ($bound + @('127.0.0.0/8','::1/128'))) {
        $owner = if ($cidr -in $Facts.campus.localSubnets) { '校园网内网' } elseif ($cidr -in $Facts.roaming.localSubnets) { 'CTExcel热点本地' } else { 'DIRECT' }
        $type = if ($cidr.Contains(':')) { 'IP-CIDR6' } else { 'IP-CIDR' }
        $at = $routes.IndexOf("  - $type,$cidr,$owner`n", [StringComparison]::Ordinal)
        Assert-SplitProfile ($at -gt $endOfMain -and $at -lt $resolveAt) "Resolved subnet priority $cidr"
    }
    $catchAll = [regex]::Matches($routes, '(?m)^  - IP-CIDR6?,(?:0\.0\.0\.0|::)/0,[^\n]+$')
    if ($Right -eq '46') {
        Assert-SplitProfile ($catchAll.Count -eq 0) 'Unnecessary dual-stack rejection'
    } else {
        $prefix = if ($Right -eq '4') { 'IP-CIDR6,::/0' } else { 'IP-CIDR,0.0.0.0/0' }
        Assert-SplitProfile ($catchAll.Count -eq 1 -and $catchAll[0].Value -eq "  - $prefix,REJECT,no-resolve" -and
                             $lastLiteral -lt $catchAll[0].Index -and $catchAll[0].Index -lt $resolveAt) 'Unsupported IP fallback'
    }
    $guards = [regex]::Matches($routes, '(?m)^  - AND,\(\(DST-PORT,[^\n]+$')
    $expectedGuards = if ($Right -eq '46') { 0 } else { $ports.Count }
    Assert-SplitProfile ($guards.Count -eq $expectedGuards) 'Unexpected address family port guards'
    foreach ($port in $ports) {
        $pair = "  - DST-PORT,$port,CTExcel热点`n"
        if ($Right -ne '46') { $pair = "  - AND,((DST-PORT,$port),($prefix,no-resolve)),REJECT`n" + $pair }
        Assert-SplitProfile ($routes.Contains($pair)) "Missing or misplaced port rule $port"
    }
    Assert-SplitProfile ($routes.TrimEnd().EndsWith("  - MATCH,CTExcel热点", [StringComparison]::Ordinal)) 'Final hotspot fallback'
    foreach ($site in $sitePolicy.Keys) {
        # A later provider can also include this service. Check the first applicable row on each plane.
        $keys = ($scopes[$site] | ForEach-Object { [regex]::Escape($_) }) -join '|'
        $route = [regex]::Match($routes, "(?m)^  - (?:SUB-RULE,\()?RULE-SET,(?:$keys)\)?,([^,\n]+)")
        $policy = [regex]::Match($Body, "(?m)^    'rule-set:(?:$keys)': ([^\n]+)")
        $answer = [regex]::Match($Body, "(?m)^    - 'RULE-SET,(?:$keys),([^'\n]+)'")
        $anchor = $sitePolicy[$site]
        $expectedExit = if ($anchor -eq 'roaming') { 'CTExcel热点' } else { '校园网内网' }
        Assert-SplitProfile ($route.Groups[1].Value -eq $expectedExit) "$site exit"
        Assert-SplitProfile ($policy.Groups[1].Value -in @("*$anchor", "&$anchor")) "$site DNS"
        Assert-SplitProfile ($answer.Groups[1].Value -eq 'real-ip' -and $answer.Index -lt $Body.IndexOf('MATCH,fake-ip')) "$site real IP"
    }
}

function Invoke-SplitCheck {
    # Release temporary YAML copies before the native parser builds its own rule tables.
    if ([GC]::GetTotalMemory($false) -gt 128MB) { [GC]::Collect() }
    $log = @(& $CorePath -t -d $scratch -f $fixture 2>&1)
    if ($LASTEXITCODE -ne 0) { throw "$caseName - Mihomo -t failed: $($log -join ' ')" }
    $skipped = @($log -match 'parse classical rule|skip invalid domain from rule provider')
    if ($skipped.Count) { throw "$caseName - Mihomo skipped input: $($skipped[0])" }
}

$caseName = 'Offline template'
if (-not $CorePath) { $CorePath = Find-SplitCore }
$CorePath = (Resolve-Path -LiteralPath $CorePath).Path
$template = [IO.File]::ReadAllText((Resolve-Path -LiteralPath $TemplatePath).Path, [Text.Encoding]::UTF8)
$boundary = $template.IndexOf("`nrule-providers:", [StringComparison]::Ordinal)
Assert-SplitProfile ($boundary -gt 0) 'Missing inline providers'
$header = $template.Substring(0, $boundary)
$ports = @([regex]::Matches($header, '(?m)^  - DST-PORT,(\d+),CTExcel热点\r?$') | ForEach-Object { $_.Groups[1].Value })
Assert-SplitProfile ($ports -contains '853' -and $ports -contains '3478') 'Missing DoT or STUN port'
$publicAddresses = [regex]::Matches($header, '(?m)^  - RULE-SET,([\w.-]+-v([46])),(校园网|CTExcel热点)(,no-resolve)?\r?$')
$literalRows = @($publicAddresses | ForEach-Object { $_.Value.TrimEnd() })
foreach ($name in 'dns-cn-v4','dns-cn-v6','dns-roaming-v4','dns-roaming-v6') {
    $dnsExit = if ($name.StartsWith('dns-cn-')) { '校园网' } else { 'CTExcel热点' }
    Assert-SplitProfile ($literalRows -contains "  - RULE-SET,$name,$dnsExit,no-resolve") "Public DNS routing $name"
}
# A config check must not need a provider URL, external assets or geodata.
Assert-SplitProfile ($header -notmatch '(?im)^(?:proxy-providers:|external-ui(?:-url)?:|geox-url:| +(?:url|path):| +-[^\r\n]*(?:GEOIP|GEOSITE|IP-ASN),)') 'External dependencies'
$headings = [regex]::new('(?m)^  ([\w.-]+):\r?$').Matches($template, ($boundary + 1))
Assert-SplitProfile ($headings.Count -gt 0) 'Empty inline providers'
$active = @{}
foreach ($match in [regex]::Matches($header, '(?m)^  - RULE-SET,([\w.-]+),')) { $active[$match.Groups[1].Value] = $true }
$sitePolicy = @{
    'github.com'='roaming'; 'avatars.githubusercontent.com'='roaming'
    'raw.githubusercontent.com'='roaming'; 'github.githubassets.com'='roaming'
    'portal.example.edu.cn'='campus_internal'; 'printer.home.arpa'='campus_internal'
}
$scopes = @{}
$privateSet = 'campus-private-ip'
$havePrivate = $false
for ($i = 0; $i -lt $headings.Count; $i++) {
    $start = $headings[$i].Index
    $name = $headings[$i].Groups[1].Value
    $end = if ($i + 1 -lt $headings.Count) { $headings[$i+1].Index } else { $template.Length }
    $metadata = $template.Substring($start, [Math]::Min(256, $end - $start))
    Assert-SplitProfile ($metadata -match '(?m)^    type: inline\r?$') "Non-inline provider $name"
    if ($metadata -match '(?m)^    behavior: classical\r?$') {
        Assert-SplitProfile ($template.Substring($start, $end - $start) -notmatch '(?:GEOIP|GEOSITE|IP-ASN),') "External geodata $name"
    }
    if (-not $active.ContainsKey($name)) { continue }
    if ($name -eq $privateSet) {
        $private = $template.Substring($start, $end - $start)
        $havePrivate = $private.Contains("'10.0.0.0/8'") -and $private.Contains("'fc00::/7'")
    }
    if ($metadata -notmatch '(?m)^    behavior: domain\r?$') { continue }
    $provider = $template.Substring($start, $end - $start)
    foreach ($site in $sitePolicy.Keys) {
        $covered = $provider.Contains("      - '$site'")
        $suffix = $site
        while (-not $covered) {
            $covered = $provider.Contains("      - '+.$suffix'")
            if (-not $suffix.Contains('.')) { break }
            $suffix = $suffix.Substring($suffix.IndexOf('.') + 1)
        }
        if ($covered) {
            if (-not $scopes.ContainsKey($site)) { $scopes[$site] = @() }
            $scopes[$site] += $name
        }
    }
}
Assert-SplitProfile ($scopes.Count -eq $sitePolicy.Count) 'Missing GitHub or campus DNS scopes'
Assert-SplitProfile $havePrivate 'Missing private campus networks'
$headings = $provider = $private = $null

function Test-SplitInputs {
    $caseName = 'Two distinct, unambiguous interfaces'
    $facts = New-SplitFacts
    $extra = New-SplitAdapter $true '4'
    $extra.alias = 'Other Ethernet'
    $extra.index = 35
    $options = @($facts.interfaces + $extra)
    Assert-SplitRejection { Select-PortableUplinks -Interfaces $options } 'CampusInterfaceAlias'
    $selected = Select-PortableUplinks -Interfaces $options -CampusInterfaceAlias $facts.campus.alias
    Assert-SplitProfile ($selected.campus.index -eq 11 -and $selected.roaming.index -eq 21) 'Exact interface override'
    Assert-SplitRejection {
        Select-PortableUplinks -Interfaces $options -CampusInterfaceAlias $extra.alias -RoamingInterfaceAlias $extra.alias
    } '不同|different'

    $caseName = 'Configuration input rejection'
    Assert-SplitRejection { ConvertTo-PortableProfile ($template.Substring(0, $boundary)) $facts } '模板|template'
    Assert-SplitRejection { ConvertTo-PortableProfile ($template.Replace('# @interfaces@', '# @missing@')) $facts } '模板|template|标记|slot'
    foreach ($aliasValue in @("wired`n  injected: true", "Wi-Fi`t", "net$([char]0x2028)alias", '  ')) {
        $facts = New-SplitFacts
        $facts.roaming.alias = $aliasValue
        Assert-SplitRejection { ConvertTo-PortableProfile $template $facts } '控制字符|网卡名|interface'
    }
    foreach ($prefixValue in '10.33.4.77/27','2001:db8:11::81/80') {
        $facts = New-SplitFacts
        $facts.roaming.localSubnets += $prefixValue
        Assert-SplitRejection { ConvertTo-PortableProfile $template $facts } '重叠|overlap'
    }
    foreach ($prefixValue in '0.0.0.0/0','::/0','10.0.0.1/33','2001:db8::1/129','bad/12') {
        $facts = New-SplitFacts
        $facts.localSubnets += $prefixValue
        Assert-SplitRejection { ConvertTo-PortableProfile $template $facts } '前缀|prefix'
    }
    foreach ($role in 'campus','roaming') {
        $facts = New-SplitFacts
        $facts.$role.hasIPv4InternetRoute = $false
        $facts.$role.hasIPv6InternetRoute = $false
        Assert-SplitRejection { ConvertTo-PortableProfile $template $facts } '默认路由|route'
    }
    foreach ($saturated in '198.18.0.0/15','fc00::/7') {
        $facts = New-SplitFacts
        $facts.localSubnets += $saturated
        Assert-SplitRejection { ConvertTo-PortableProfile $template $facts } '重叠|地址池|pool'
    }

    $caseName = 'Campus DNS selection'
    $facts = New-SplitFacts
    Set-SplitCampusDns $facts @('127.0.0.1','::1','0.0.0.0','::','fe80::53%21','198.18.0.53','fdfe:dcba:9876::53','broken')
    Assert-SplitRejection { ConvertTo-PortableProfile $template $facts } 'DNS'
    $facts.campus.index6 = 37
    Set-SplitCampusDns $facts @('223.5.5.5','10.33.4.53','10.33.4.53','fe80::53','fe80::53%37','fe80::53%11','127.0.0.1')
    $body = Get-SplitBody (ConvertTo-PortableProfile $template $facts)
    $internal = Get-SplitSection $body '^ +[^\n]+&campus_internal\n(?: +\- [^\n]+\n)+'
    Assert-SplitProfile ($internal.Contains("'10.33.4.53#校园网内网'") -and $internal.Contains("'udp://[fe80::53%2537]:53#校园网内网'")) 'Private DNS or link-local scope'
    Assert-SplitProfile ([regex]::Matches($internal, '(?m)^ +- ').Count -eq 2) 'Duplicate, public or invalid DNS leaked into campus lookup'
    Set-SplitCampusDns $facts @('223.5.5.5')
    $body = Get-SplitBody (ConvertTo-PortableProfile $template $facts)
    Assert-SplitProfile ($body -match '(?m)&campus_internal\n +- ''223\.5\.5\.5#校园网内网') 'Public-only campus DNS selection'
    $facts = New-SplitFacts '4' '46'
    Set-SplitCampusDns $facts @()
    $body = Get-SplitBody (ConvertTo-PortableProfile -Template $template -Facts $facts -WarningAction SilentlyContinue)
    $internal = Get-SplitSection $body '^ +[^\n]+&campus_internal\n(?: +\- [^\n]+\n)+'
    Assert-SplitProfile ($internal.Contains("'10.33.4.1#校园网内网'")) 'Missing on-link gateway fallback'
    $facts.campus.ipv4Gateways = @('192.0.2.1')
    $facts.campus.gateway = '192.0.2.1'
    Assert-SplitRejection { ConvertTo-PortableProfile $template $facts } 'DNS|网关|gateway'

    $caseName = 'Prefix normalization and address pool avoidance'
    $facts = New-SplitFacts
    $facts.localSubnets += @('198.18.9.32/27','fdfe:dcba:9876::19/96','fd92:dfa8:86e3::/64',
                             '10.33.4.65/26','10.33.4.70/26','10.33.4.128/25')
    $alternate = ConvertTo-PortableProfile $template $facts
    $body = Get-SplitBody $alternate
    Assert-SplitProfile ($body.Contains('fake-ip-range: 198.19.0.1/16')) 'Overlapping IPv4 fake-IP pool'
    Assert-SplitProfile ($body.Contains('fake-ip-range6: fdd1:5c46:3c3b::1/64') -and
                         $body.Contains('    - fdd1:5c46:3c3b::1/126')) 'IPv6 fake-IP pool and TUN address diverged'
    $specific = 'IP-CIDR,10.33.4.64/26,DIRECT,no-resolve'
    $broader = 'IP-CIDR,10.33.4.0/25,校园网内网,no-resolve'
    Assert-SplitProfile (-not $body.Contains($specific) -and $body.Contains($broader)) 'Unselected adapter must not capture campus traffic'

    $caseName = 'Windows line endings'
    $windowsTemplate = $template.Replace("`r`n", "`n").Replace("`n", "`r`n")
    $windowsResult = ConvertTo-PortableProfile -Template $windowsTemplate -Facts $facts
    Assert-SplitProfile ($windowsResult.Equals($alternate.Replace("`r`n", "`n").Replace("`n", "`r`n"), [StringComparison]::Ordinal)) 'CRLF changed the profile'
    [IO.File]::WriteAllText($fixture, $windowsResult, [Text.UTF8Encoding]::new($false))
    $alternate = $windowsTemplate = $windowsResult = $null
    Invoke-SplitCheck
}

$scratch = Join-Path $ScratchRoot ('profiles-' + [guid]::NewGuid().ToString('N'))
$scratch = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($scratch)
$fixture = Join-Path $scratch 'fixture.yaml'
[void][IO.Directory]::CreateDirectory($scratch)
try {
    if (-not $SmokeOnly) { Test-SplitInputs }
    foreach ($leftFamily in '46','4','6') {
        foreach ($rightFamily in '46','4','6') {
            if ($SmokeOnly -and ($leftFamily -ne '6' -or $rightFamily -ne '4')) { continue }
            $caseName = "Campus $leftFamily, hotspot $rightFamily"
            $facts = New-SplitFacts $leftFamily $rightFamily
            # A single-stack public route can coexist with private DNS on the other family.
            if ($leftFamily -eq '4' -and $rightFamily -eq '6') {
                Set-SplitCampusDns $facts @('fe80::53%11')
            } elseif ($leftFamily -eq '6' -and $rightFamily -eq '4') {
                $facts.campus.ipv4Addresses = @('10.33.4.70')
                $facts.campus.ipv4Address = '10.33.4.70'
                $facts.campus.localSubnets += '10.33.4.0/25'
                $facts.localSubnets += '10.33.4.0/25'
                Set-SplitCampusDns $facts @('10.33.4.53')
            }
            $document = ConvertTo-PortableProfile -Template $template -Facts $facts
            $body = Get-SplitBody $document
            Test-SplitMatrix $body $facts $leftFamily $rightFamily
            if ($leftFamily -eq '4' -and $rightFamily -eq '6') {
                Assert-SplitProfile ($body.Contains("'udp://[fe80::53%2511]:53#校园网内网'")) 'Link-local DNS lost on IPv4 campus'
            } elseif ($leftFamily -eq '6' -and $rightFamily -eq '4') {
                Assert-SplitProfile ($body.Contains("'10.33.4.53#校园网内网'")) 'On-link DNS lost on IPv6 campus'
            }
            [IO.File]::WriteAllText($fixture, $document, [Text.UTF8Encoding]::new($false))
            $document = $null
            if ($SmokeOnly) { $template = $null }
            Invoke-SplitCheck
            Write-Output "$caseName - passed (Mihomo -t)"
        }
    }
} finally {
    # Mihomo also creates its local cache during -t.
    foreach ($generatedName in 'fixture.yaml','cache.db') {
        $generatedFile = Join-Path $scratch $generatedName
        if ([IO.File]::Exists($generatedFile)) { [IO.File]::Delete($generatedFile) }
    }
    if ([IO.Directory]::GetFileSystemEntries($scratch).Length -eq 0) { [IO.Directory]::Delete($scratch) }
}
$scope = if ($SmokeOnly) { 'smoke test' } else { 'matrix' }
Write-Output "Offline profile $scope passed (PowerShell $($PSVersionTable.PSVersion))."
