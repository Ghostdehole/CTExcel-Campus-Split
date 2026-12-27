# Runs entirely offline under Windows PowerShell 5.1 and PowerShell 7.
$ErrorActionPreference = 'Stop'
$WarningPreference = 'SilentlyContinue'
. (Join-Path (Split-Path -Parent $PSScriptRoot) 'Snapshot.ps1')
Add-Type -AssemblyName System.IO.Compression
$checks = 0
function Assert-Case($Condition, $Message) {
    if (-not $Condition) { throw $Message }
    $script:checks++
}
function Assert-Failure([scriptblock]$Action, $Message) {
    $failed = $false
    try { $null = & $Action } catch { $failed = $true }
    Assert-Case $failed $Message
}
function Add-TestPart($Archive, [string]$Name, [byte[]]$Bytes) {
    $entry = $Archive.CreateEntry($Name).Open()
    try { $entry.Write($Bytes, 0, $Bytes.Length) } finally { $entry.Dispose() }
}
function New-TestPackage([int]$Run, [string]$Fault = '') {
    $stamp = if ($Fault -eq 'older') { '202612242203' } else { '202612252203' }
    $identity = if ($Fault -in 'sameId','newSource') { '0123456789ab' } else { '665b44bf4f3f' }
    $source = "$stamp-$identity"
    $tag = "split-$source-r$Run"
    $headline = "# CTExcel Campus Split`n# Ghostdehole/routing-rules rules-$source`n"
    $body = $headline + "# test $Run`nrule-providers:`n# " + ('x' * 1MB)
    if ($Fault -eq 'boundary') {
        $prefix = $headline.Replace("`n","`r`n") + '# '
        $body = $prefix + ('x' * (1MB - 2 - $prefix.Length)) + "`r`nrule-providers:`r`n# 中文测试"
    }
    if ($Fault -eq 'header') { $body = $body.Replace('CTExcel','Other') }
    if ($Fault -eq 'sourceHeader') { $body = $body.Replace("rules-$source",'rules-202612242203-665b44bf4f3f') }
    if ($Fault -eq 'providers') { $body = $body.Replace('rule-providers:','removed:') }
    if ($Fault -eq 'small') { $body = $body.Substring(0,100) }
    $template = [Text.Encoding]::UTF8.GetBytes($body)
    $info = @{
        schema=1; format='ctexcel-inline-v1'; release=$tag
        upstream=@{
            repo='Ghostdehole/routing-rules'; tag="rules-$source"; published_at='2026-12-26T13:09:34Z'
            release_id=60; commit='a'*40; sha256=@{ SHA256SUMS=$identity+('b'*52); 'release.json'='c'*64; 'router.tar.gz'='d'*64 }
        }
        selection=@{ options=@(@{id='demo'}); plan=@(@{provider='demo'}) }
        template=@{ sha256=(Get-CTExcelDigest $template); bytes=$template.Length }
    }
    switch ($Fault) {
        'repo' { $info.upstream.repo = 'different/project' }
        'schema' { $info.schema = '1' }
        'format' { $info.format = 'different' }
        'date' { $info.upstream.published_at = '2026-12-01T09:00:00Z' }
        'oldId' { $info.upstream.release_id = 59 }
        'invalidId' { $info.upstream.release_id = $true }
        'newSource' { $info.upstream.release_id = 61; $info.upstream.sha256.'release.json' = 'd'*64 }
        'commit' { $info.upstream.commit = 'd'*40 }
        'receipt' { $info.upstream.sha256.'release.json' = 'd'*64 }
        'input' { $info.upstream.sha256.'router.tar.gz' = 'f'*64 }
        'sums' { $info.upstream.sha256.SHA256SUMS = 'f'*64 }
        'selection' { $info.selection.plan = @() }
        'tag' { $info.upstream.tag = 'rules-202612242203-665b44bf4f3f' }
        'version' { $info.release = "split-$source-r999" }
        'hash' { $info.template.sha256 = '0'*64 }
        'hashArray' { $info.template.sha256 = @() }
        'length' { $info.template.bytes-- }
        'encoding' { $template[100] = 255; $info.template.sha256 = Get-CTExcelDigest $template }
    }
    $json = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $info -Depth 6 -Compress))
    if ($Fault -eq 'bom') { $json = [byte[]]([Text.Encoding]::UTF8.GetPreamble() + $json) }
    $ms = [IO.MemoryStream]::new()
    $archive = [IO.Compression.ZipArchive]::new($ms, [IO.Compression.ZipArchiveMode]::Create, $true)
    try {
        Add-TestPart $archive 'data/sources.json' $json
        Add-TestPart $archive 'data/NOTICES.txt' ([Text.Encoding]::UTF8.GetBytes('notice'))
        if ($Fault -ne 'missing') { Add-TestPart $archive 'data/rules.template' $template }
        if ($Fault -eq 'duplicate') { Add-TestPart $archive 'DATA/rules.template' $template }
        Add-TestPart $archive 'Generate.ps1' ([Text.Encoding]::UTF8.GetBytes("throw 'must never run'"))
        Add-TestPart $archive '../ignored.txt' ([byte[]]@(1,2,3))
    } finally { $archive.Dispose() }
    $zip = $ms.ToArray()
    $ms.Dispose()
    $asset = @{
        name='CTExcel-Campus-Split.zip'; state='uploaded'; size=$zip.Length
        browser_download_url="https://github.com/Ghostdehole/CTExcel-Campus-Split/releases/download/$tag/CTExcel-Campus-Split.zip"
        digest=('sha256:' + (Get-CTExcelDigest $zip))
    }
    $metadata = @{
        name='sources.json'; state='uploaded'; size=$json.Length; digest=('sha256:' + (Get-CTExcelDigest $json))
        browser_download_url="https://github.com/Ghostdehole/CTExcel-Campus-Split/releases/download/$tag/sources.json"
    }
    $api = @{tag_name=$tag; draft=$false; prerelease=$false; assets=@($asset,$metadata); author=@{login='github-actions[bot]'}}
    [pscustomobject]@{ Tag=$tag; Body=$template; Json=$json; Zip=$zip; Api=$api; Asset=$asset; Sources=$metadata }
}


# Run real handler initialization and response checks, replacing only the send
# expression. No HTTP call survives in the test script block.
Add-Type -AssemblyName System.Net.Http
$requestSource = (Get-Command Invoke-CTExcelRequest).ScriptBlock.ToString()
$send = '$client.GetAsync($Url, [Net.Http.HttpCompletionOption]::ResponseHeadersRead, $deadline.Token).GetAwaiter().GetResult()'
if (-not $requestSource.Contains($send)) { throw 'Update the HTTP fixture before running tests.' }
$offlineRequest = [scriptblock]::Create($requestSource.Replace($send,'(Get-TestReply $Url $handler)'))
function Get-TestReply($Url, $Handler) {
    if ($Handler.UseCookies -or $Handler.AllowAutoRedirect -or $Handler.UseDefaultCredentials -or
        $Handler.Credentials -or $Handler.Proxy.Credentials) { throw 'Unexpected credential or redirect policy' }
    $script:sent += $Url
    $reply = [Net.Http.HttpResponseMessage]::new()
    if ($script:sent.Count -eq 1 -and $script:redirect) {
        $reply.StatusCode = 302
        $reply.Headers.Location = [uri]$script:redirect
    } else {
        $reply.StatusCode = $script:status
        $reply.Content = [Net.Http.ByteArrayContent]::new([byte[]]@(1,2,3))
        $reply.Content.Headers.ContentLength = $script:contentLength
    }
    return $reply
}
$sent = @()
$status = 200
$contentLength = 3
$redirect = 'https://release-assets.githubusercontent.com/signed?temporary=yes'
$dummy = 'https://example.invalid/test'
$initialTls = [Net.ServicePointManager]::SecurityProtocol
$received = & $offlineRequest $dummy 3 -Asset
Assert-Case (($received -join ',') -eq '1,2,3' -and $sent.Count -eq 2) 'Asset redirect'
Assert-Case ([Net.ServicePointManager]::SecurityProtocol -eq $initialTls) 'Changed global TLS settings'
$sent = @()
Assert-Failure { & $offlineRequest $dummy 3 } 'Allowed API redirect'
$sent = @()
$redirect = 'https://example.invalid/redirect'
Assert-Failure { & $offlineRequest $dummy 3 -Asset } 'Allowed external redirect'
$redirect = $null
$contentLength = 4
Assert-Failure { & $offlineRequest $dummy 4 -Asset } 'HTTP truncated body'
$contentLength = 3
$status = 206
Assert-Failure { & $offlineRequest $dummy 3 -Asset } 'Accepted partial HTTP response'

# Replace the HTTP boundary before any snapshot call, even the offline path.
$online = $null
$race = $null
$requests = @()
function Invoke-CTExcelRequest([string]$Url, [int]$Limit, [switch]$Asset) {
    $script:requests += $Url
    if (-not $script:online) { throw 'offline' }
    if (-not $Asset) {
        if ($Url -cne 'https://api.github.com/repos/Ghostdehole/CTExcel-Campus-Split/releases/latest') { throw 'wrong API' }
        return ,([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json $script:online.Api -Depth 6 -Compress)))
    }
    if ($script:race) {
        [IO.File]::WriteAllBytes($script:cache, $script:race.Zip)
        $script:race = $null
    }
    if ($Url -cne $script:online.Asset.browser_download_url -or $Limit -gt 96MB) { throw 'wrong download' }
    return ,$script:online.Zip
}
function Assert-Version([string]$Expected, [switch]$Refresh) {
    $result = @(Get-CTExcelSnapshot -Root $script:root -Refresh:$Refresh)
    Assert-Case ($result.Count -eq 1 -and $result[0].Metadata.release -ceq $Expected -and
        $result[0].Template -is [string] -and $result[0].Template.Length -gt 1MB) "Expected only $Expected"
}

$root = [IO.Path]::Combine([IO.Path]::GetTempPath(), 'ctexcel-' + [guid]::NewGuid().ToString('N'))
$data = [IO.Path]::Combine($root,'data')
$cacheDir = [IO.Path]::Combine($root,'.rules-cache')
$cache = [IO.Path]::Combine($cacheDir,'current.zip')
$templatePath = [IO.Path]::Combine($data,'rules.template')
$infoPath = [IO.Path]::Combine($data,'sources.json')
[void][IO.Directory]::CreateDirectory($data)
try {
    $a = New-TestPackage 1
    $b = New-TestPackage 2
    $c = New-TestPackage 3
    $d = New-TestPackage 4
    Assert-Failure { Get-CTExcelSnapshot -Root $root -Refresh } 'No data and no network'
    $online = $a
    $online.Api.assets = @(@{name='source.zip'},$a.Sources,$a.Asset,@{name='SHA256SUMS'})
    $requests = @()
    $why = ''
    try { $null = Get-CTExcelSnapshot -Root $root } catch { $why = $_.Exception.Message }
    Assert-Case (-not $requests.Count -and $why.Contains('Update-Rules.cmd') -and $why.Contains('正式发行包')) 'Code ZIP must explain offline setup'
    Assert-Case (-not [IO.Directory]::Exists($cacheDir)) 'Default invocation created a download cache'
    $notice = @()
    $initial = @(Get-CTExcelSnapshot -Root $root -Refresh -WarningVariable notice)
    Assert-Case ($initial.Count -eq 1 -and $initial[0].Metadata.release -ceq $a.Tag) 'First explicit download failed'
    Assert-Case (($notice -join '') -match 'MiB.*系统出口.*计费') 'First download did not warn about roaming cost'
    Assert-Case ($requests.Count -eq 2 -and $requests[1] -ceq $a.Asset.browser_download_url) 'Selected an auxiliary release asset'
    $requests = @()
    Assert-Version $a.Tag -Refresh
    Assert-Case ($requests.Count -eq 1) 'Re-downloaded a verified unchanged archive'
    Assert-Case ([IO.File]::Exists($cache) -and (Get-CTExcelDigest ([IO.File]::ReadAllBytes($cache))) -ceq
        (Get-CTExcelDigest $a.Zip)) 'Cache is not the complete ZIP'
    $online = $null
    $requests = @()
    Assert-Version $a.Tag
    Assert-Case (-not $requests.Count) 'Valid cache attempted network'
    Assert-Version $a.Tag -Refresh
    [IO.File]::WriteAllBytes($templatePath,$b.Body)
    [IO.File]::WriteAllBytes($infoPath,$b.Json)
    $requests = @()
    Assert-Version $b.Tag
    Assert-Case (-not $requests.Count) 'Valid bundle attempted network'
    $online = $b
    $notice = @()
    $same = Get-CTExcelSnapshot -Root $root -Refresh -WarningVariable notice
    Assert-Case ($requests.Count -eq 1 -and -not $notice.Count -and $same.Metadata.release -ceq $b.Tag) 'Unchanged bundle re-downloaded or warned'
    $requests = @()
    $online = $c
    $notice = @()
    $updated = Get-CTExcelSnapshot -Root $root -Refresh -WarningVariable notice
    Assert-Case ($updated.Metadata.release -ceq $c.Tag -and ($notice -join '') -match 'MiB.*系统出口.*计费') 'Updated archive warning missing'
    Assert-Version $c.Tag
    Assert-Case ($requests.Count -eq 2) 'Expected only API + pinned asset'
    $requests = @()
    $online = $a
    Assert-Version $c.Tag -Refresh
    $online = New-TestPackage 5 older
    Assert-Version $c.Tag -Refresh
    Assert-Case ($requests.Count -eq 2) 'An older release incurred an unnecessary archive transfer'
    $online = New-TestPackage 5 date
    Assert-Version $c.Tag -Refresh
    foreach ($fault in 'oldId','sameId','commit','receipt','input','selection','sourceHeader') {
        $online = New-TestPackage 5 $fault
        Assert-Version $c.Tag -Refresh
        Assert-Case ((Get-CTExcelDigest ([IO.File]::ReadAllBytes($cache))) -ceq (Get-CTExcelDigest $c.Zip)) "Replaced cache on $fault"
    }
    $online = $d
    $race = New-TestPackage 6
    $latest = $race
    Assert-Version $latest.Tag -Refresh
    Assert-Version $latest.Tag
    $online = New-TestPackage 7
    $online.Zip = [byte[]]$online.Zip[0..100]
    Assert-Version $latest.Tag -Refresh
    Assert-Case ((Get-CTExcelDigest ([IO.File]::ReadAllBytes($cache))) -ceq (Get-CTExcelDigest $latest.Zip)) 'Bad update overwrote cache'
    Assert-Case (-not [IO.File]::Exists([IO.Path]::Combine($root,'Generate.ps1'))) 'Extracted a script'
    Assert-Case (-not [IO.Directory]::GetFiles($cacheDir,'*.tmp').Count) 'Leaked staging file'

    # Windows can deny replacement of a file that is still readable.
    if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) {
        $online = New-TestPackage 7
        $held = [IO.File]::Open($cache, 'Open', 'Read', 'Read')
        try { Assert-Version $latest.Tag -Refresh }
        finally { $held.Dispose() }
        Assert-Version $latest.Tag
    }

    # Release an exclusive lock immediately after the second failed read. The
    # stale download must not overwrite a cache whose version we could not read.
    $online = $d
    $originalReader = (Get-Command Read-CTExcelFile).ScriptBlock
    $busyReads = 0
    $held = [IO.File]::Open($cache, 'Open', 'Read', 'None')
    try {
        & {
            function Read-CTExcelFile([string]$Path, [int]$Limit) {
                if ($Path -eq $script:cache) { $script:busyReads++ }
                try { return ,(& $script:originalReader $Path $Limit) }
                finally {
                    if ($Path -eq $script:cache -and $script:busyReads -eq 2) { $script:held.Dispose() }
                }
            }
            $null = Get-CTExcelSnapshot -Root $script:root -Refresh
        }
    } finally { $held.Dispose() }
    Assert-Case ($busyReads -eq 2) 'Missed cache lock race'
    Assert-Version $latest.Tag

    # A moving latest tag cannot authorize a different archive at a fixed URL.
    $online = New-TestPackage 7
    $other = New-TestPackage 8
    $online.Zip = $other.Zip
    $online.Asset.size = $online.Zip.Length
    $online.Asset.digest = 'sha256:' + (Get-CTExcelDigest $online.Zip)
    Assert-Version $latest.Tag -Refresh
    $online.Zip = [byte[]]$online.Zip[0..($online.Zip.Length - 12)]
    $online.Asset.size = $online.Zip.Length
    $online.Asset.digest = 'sha256:' + (Get-CTExcelDigest $online.Zip)
    Assert-Version $latest.Tag -Refresh
    Assert-Case (-not [IO.Directory]::GetFiles($cacheDir,'*.tmp').Count) 'Leaked staging file after replacement failure'

    [IO.File]::WriteAllBytes($cache,[byte[]]@(0,1))
    Assert-Version $b.Tag
    [IO.File]::WriteAllBytes($templatePath,$a.Body)
    $requests = @()
    Assert-Failure { Get-CTExcelSnapshot -Root $root } 'Broken bundle accepted'
    Assert-Case (-not $requests.Count) 'Broken bundle unexpectedly fetched rules'
    $online = $d
    Assert-Version $d.Tag -Refresh
    [IO.File]::WriteAllBytes($cache,[byte[]]@())
    [IO.File]::WriteAllBytes($templatePath,$b.Body)
    Assert-Version $d.Tag -Refresh
    $online = New-TestPackage 7 boundary
    $boundary = Get-CTExcelSnapshot -Root $root -Refresh
    Assert-Case ($boundary.Metadata.release -ceq $online.Tag -and $boundary.Template.EndsWith('中文测试')) 'Split rule-providers header or UTF-8 decoding'
    $online = New-TestPackage 9 newSource
    Assert-Version $online.Tag -Refresh
    Assert-Version $online.Tag
    foreach ($fault in 'header','sourceHeader','providers','small','repo','schema','format','tag','version','hash','hashArray','length','encoding','bom','missing','duplicate','invalidId','sums','selection') {
        $bad = New-TestPackage 7 $fault
        Assert-Failure { Read-CTExcelArchive $bad.Zip $bad.Tag } "Accepted $fault"
    }
    foreach ($fault in 'draft','prerelease','owner','tag','absent','multiple','caseAlias','url','digest','digestArray','size','oversize','state','name',
        'missingSources','duplicateSources','sourceUrl','sourceState','sourceSize','sourceHash','sourceOversize') {
        $online = New-TestPackage 9
        switch ($fault) {
            'draft' { $online.Api.draft = $true }
            'prerelease' { $online.Api.prerelease = $true }
            'owner' { $online.Api.author.login = 'other' }
            'missingSources' { $online.Api.assets = @($online.Asset) }
            'duplicateSources' { $online.Api.assets += @{name='SOURCES.json'} }
            'sourceUrl' { $online.Sources.browser_download_url = 'https://example.invalid/sources.json' }
            'sourceState' { $online.Sources.state = 'starter' }
            'sourceSize' { $online.Sources.size++ }
            'sourceHash' { $online.Sources.digest = 'sha256:' + '0'*64 }
            'sourceOversize' { $online.Sources.size = 4MB + 1 }
            'tag' { $online.Api.tag_name = 'split-../main' }
            'absent' { $online.Api.assets = @(@{name='source.zip'},@{name='sources.json'},@{name='SHA256SUMS'}) }
            'multiple' { $online.Api.assets += $online.Asset }
            'caseAlias' { $online.Api.assets += @{name='ctexcel-campus-split.zip'} }
            'url' { $online.Asset.browser_download_url = 'https://example.invalid/file' }
            'digest' { $online.Asset.digest = 'sha256:' + '0'*64 }
            'digestArray' { $online.Asset.digest = @() }
            'size' { $online.Asset.size++ }
            'oversize' { $online.Asset.size = 96MB + 1 }
            'state' { $online.Asset.state = 'starter' }
            'name' { $online.Asset.name = '../CTExcel-Campus-Split.zip' }
        }
        $requests = @()
        Assert-Failure { Get-CTExcelRelease } "Accepted release $fault"
        if ($fault -notin 'digest','size','sourceSize','sourceHash') { Assert-Case ($requests.Count -eq 1) "Fetched unsafe $fault" }
    }
    Assert-Case (Test-CTExcelAssetRedirect 'https://release-assets.githubusercontent.com/signed?temporary=yes') 'GitHub CDN rejected'
    foreach ($url in 'http://release-assets.githubusercontent.com/file','https://example.invalid/file',
        'https://release-assets.githubusercontent.com.example.invalid/file',
        'https://user@objects.githubusercontent.com/file','https://objects.githubusercontent.com:444/file','/relative') {
        Assert-Case (-not (Test-CTExcelAssetRedirect $url)) 'Unsafe redirect accepted'
    }
    $stream = [IO.MemoryStream]::new([byte[]]@(1,2,3))
    try {
        Assert-Failure { Read-CTExcelBytes $stream 4 4 } 'Accepted incomplete body'
        $stream.Position = 0
        Assert-Failure { Read-CTExcelBytes $stream 4 3 ([pscustomobject]@{ElapsedMilliseconds=240000}) } 'Exceeded four minute deadline'
        Assert-Failure { Read-CTExcelBytes $stream 256MB (256MB + 1) } 'Oversized template declaration'
        Assert-Failure { Read-CTExcelBytes $stream 4MB (4MB + 1) } 'Oversized metadata declaration'
        Assert-Case (((Read-CTExcelBytes $stream 4 3 ([pscustomobject]@{ElapsedMilliseconds=160000})) -join ',') -eq '1,2,3') 'Stopped before four minutes'
        $stream.Position = 0
        Assert-Failure { Read-CTExcelBytes $stream 2 } 'Accepted oversized body without Content-Length'
        $stream.Position = 0
        Assert-Case (((Read-CTExcelBytes $stream 4) -join ',') -eq '1,2,3') 'Unknown length included padding'
    } finally { $stream.Dispose() }
} finally {
    foreach ($file in $templatePath,$infoPath,$cache,([IO.Path]::Combine($cacheDir,'update.lock'))) {
        if ([IO.File]::Exists($file)) { [IO.File]::Delete($file) }
    }
    foreach ($dir in $cacheDir,$data,$root) {
        if ([IO.Directory]::Exists($dir)) { [IO.Directory]::Delete($dir) }
    }
}
Write-Output "snapshot: $checks checks passed (PowerShell $($PSVersionTable.PSVersion))"
