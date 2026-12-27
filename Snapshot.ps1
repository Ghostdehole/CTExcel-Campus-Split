# Dot-sourced by Generate.ps1. No scripts or files are extracted from a release.
function Get-CTExcelDigest([byte[]]$Bytes) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { [BitConverter]::ToString($sha.ComputeHash($Bytes)).Replace('-','').ToLowerInvariant() }
    finally { $sha.Dispose() }
}

function Read-CTExcelBytes([IO.Stream]$Stream, [int]$Limit, [long]$Expected = -1, $Timer = [Diagnostics.Stopwatch]::StartNew()) {
    if ($Expected -gt $Limit) { throw '数据超过大小限制。' }
    # Fill one exact-sized buffer. MemoryStream growth and ToArray otherwise
    # make several extra copies of a full inline template in Windows PowerShell.
    $capacity = if ($Expected -ge 0) { [int]$Expected } else { $Limit }
    $buffer = [byte[]]::new($capacity)
    $used = 0
    while ($true) {
        $remaining = 240000 - $Timer.ElapsedMilliseconds
        if ($remaining -le 0) { throw '读取规则超时。' }
        if ($used -lt $capacity) {
            $read = $Stream.ReadAsync($buffer, $used, [Math]::Min(1MB, $capacity - $used))
        } else {
            # Check EOF even when the declared length was reached.
            $read = $Stream.ReadAsync([byte[]]::new(1), 0, 1)
        }
        if (-not $read.Wait([int]$remaining)) { throw '读取规则超时。' }
        if ($read.Result -eq 0) { break }
        $used += $read.Result
        if ($used -gt $capacity) { throw '数据超过大小限制。' }
    }
    if (-not $used -or ($Expected -ge 0 -and $used -ne $Expected)) { throw '数据不完整。' }
    if ($used -eq $capacity) { return ,$buffer }
    $short = [byte[]]::new($used)
    [Array]::Copy($buffer, $short, $used)
    return ,$short
}

function Read-CTExcelFile([string]$Path, [int]$Limit) {
    for ($attempt = 0; ; $attempt++) {
        try {
            $stream = [IO.File]::Open($Path, 'Open', 'Read', ([IO.FileShare]::Read -bor [IO.FileShare]::Delete))
            break
        } catch [IO.IOException] {
            if ($attempt -ge 3) { throw }
            Start-Sleep -Milliseconds 100
        }
    }
    try {
        if ($stream.Length -eq 0 -or $stream.Length -gt $Limit) { throw [IO.InvalidDataException]::new('规则文件大小无效。') }
        return ,(Read-CTExcelBytes $stream $Limit $stream.Length)
    } finally { $stream.Dispose() }
}

function ConvertFrom-CTExcelJson([byte[]]$Bytes) {
    $text = [Text.UTF8Encoding]::new($false, $true).GetString($Bytes)
    if ($text -cnotmatch '\A\s*\{') { throw '规则元数据不是 UTF-8 JSON 对象。' }
    $params = @{ InputObject=$text; ErrorAction='Stop' }
    if ((Get-Command ConvertFrom-Json).Parameters.ContainsKey('DateKind')) { $params.DateKind = 'String' }
    ConvertFrom-Json @params
}

function Read-CTExcelSnapshotData([byte[]]$SourceBytes, [byte[]]$TemplateBytes, [string]$Release) {
    $info = ConvertFrom-CTExcelJson $SourceBytes
    $upstream = $info.upstream
    $template = $info.template
    if (($info.schema -isnot [int] -and $info.schema -isnot [long]) -or $info.schema -ne 1 -or
        $info.format -isnot [string] -or $info.format -cne 'ctexcel-inline-v1' -or
        $upstream.repo -isnot [string] -or $upstream.repo -cne 'Ghostdehole/routing-rules' -or
        $info.release -isnot [string] -or ($Release -and $info.release -cne $Release) -or
        $info.release -cnotmatch '\Asplit-([0-9]{12})-([0-9a-f]{12})-r([1-9][0-9]{0,17})\z') {
        throw '规则格式或版本不匹配。'
    }
    $date = [datetime]::ParseExact($Matches[1], 'yyyyMMddHHmm', [Globalization.CultureInfo]::InvariantCulture)
    $run = [long]$Matches[3]
    $prefix = $Matches[2]
    if ($upstream.tag -isnot [string] -or $upstream.tag -cne ('rules-' + $Matches[1] + '-' + $prefix) -or
        ($upstream.release_id -isnot [int] -and $upstream.release_id -isnot [long]) -or $upstream.release_id -le 0 -or
        $upstream.commit -isnot [string] -or $upstream.commit -cnotmatch '\A[0-9a-f]{40}\z' -or
        $upstream.sha256.'release.json' -isnot [string] -or $upstream.sha256.SHA256SUMS -isnot [string] -or
        -not $upstream.sha256.SHA256SUMS.StartsWith($prefix, [StringComparison]::Ordinal)) {
        throw '上游规则版本不匹配。'
    }
    foreach ($entry in $upstream.sha256.PSObject.Properties) {
        if ($entry.Value -isnot [string] -or $entry.Value -cnotmatch '\A[0-9a-f]{64}\z') { throw '上游文件摘要无效。' }
    }
    if ($info.selection.plan -isnot [array] -or -not $info.selection.plan.Count -or
        $info.selection.options -isnot [array] -or -not $info.selection.options.Count) {
        throw '规则目录或默认分流计划缺失。'
    }
    $published = $upstream.published_at
    if ($published -is [datetime]) { $published = $published.ToUniversalTime().ToString('u').Replace(' ', 'T') }
    if ($published -isnot [string]) { throw '上游发布时间无效。' }
    $timestamp = [datetime]::ParseExact($published, "yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture)
    if (($template.bytes -isnot [int] -and $template.bytes -isnot [long]) -or $template.bytes -ne $TemplateBytes.Length -or
        $TemplateBytes.Length -lt 1MB -or $TemplateBytes.Length -gt 256MB -or
        $template.sha256 -isnot [string] -or $template.sha256 -cnotmatch '\A[0-9a-f]{64}\z' -or
        $template.sha256 -cne (Get-CTExcelDigest $TemplateBytes)) {
        throw '规则模板长度或 SHA-256 校验失败。'
    }
    # Validate UTF-8 without retaining a second, UTF-16 copy of every candidate.
    # Overlap chunks so the ASCII provider header may straddle a read boundary.
    [void][Text.UTF8Encoding]::new($false, $true).GetCharCount($TemplateBytes)
    for ($start = 0; $start -lt $TemplateBytes.Length; $start += 1MB) {
        $count = [Math]::Min(1MB + 32, $TemplateBytes.Length - $start)
        $header = [Text.Encoding]::ASCII.GetString($TemplateBytes, $start, $count)
        if ($start -eq 0 -and $header -cnotmatch ('\A# CTExcel Campus Split\r?\n# Ghostdehole/routing-rules ' + $upstream.tag + '\r?\n')) {
            throw '规则模板标题或上游版本无效。'
        }
        if ($header -cmatch '\nrule-providers:\r?\n') { break }
    }
    if ($start -ge $TemplateBytes.Length) { throw '规则模板结构不完整。' }
    [pscustomobject]@{
        TemplateBytes=$TemplateBytes; Metadata=$info; SourceDate=$date; Published=$timestamp
        SourcesDigest=('sha256:' + (Get-CTExcelDigest $SourceBytes)); SourcesLength=$SourceBytes.Length
        Run=$run; ArchiveDigest=$null; ArchiveLength=0
    }
}

function Read-CTExcelArchive([byte[]]$Bytes, [string]$Release) {
    if ($Bytes.Length -gt 96MB) { throw '规则包超过大小限制。' }
    Add-Type -AssemblyName System.IO.Compression -ErrorAction Stop
    $stream = [IO.MemoryStream]::new($Bytes, $false)
    try {
        $zip = [IO.Compression.ZipArchive]::new($stream, [IO.Compression.ZipArchiveMode]::Read)
        try {
            $data = @{}
            foreach ($name in 'data/sources.json','data/rules.template') {
                $entries = @($zip.Entries | Where-Object { $_.FullName -eq $name })
                if ($entries.Count -ne 1 -or $entries[0].FullName -cne $name) { throw '规则包缺少唯一的根目录数据文件。' }
                $limit = if ($name -eq 'data/sources.json') { 4MB } else { 256MB }
                $part = $entries[0].Open()
                try { $data[$name] = Read-CTExcelBytes $part $limit $entries[0].Length }
                finally { $part.Dispose() }
            }
            Read-CTExcelSnapshotData $data['data/sources.json'] $data['data/rules.template'] $Release
        } finally { $zip.Dispose() }
    } finally { $stream.Dispose() }
}

function Test-CTExcelNewer($Candidate, $Current) {
    if (-not $Current) { return $true }
    # A larger build number cannot override an older or conflicting upstream release.
    $before = $Current.Metadata.upstream
    $after = $Candidate.Metadata.upstream
    if ($Candidate.Run -le $Current.Run -or $Candidate.SourceDate -lt $Current.SourceDate -or
        $Candidate.Published -lt $Current.Published -or $after.release_id -lt $before.release_id) { return $false }
    if ($after.tag -cne $before.tag) { return $after.release_id -gt $before.release_id }
    # A rebuild can change the template or consume additional inputs. All shared
    # upstream hashes, including the receipt and core checksums, must agree.
    if ($after.commit -cne $before.commit) { return $false }
    foreach ($entry in $before.sha256.PSObject.Properties) {
        $other = $after.sha256.PSObject.Properties[$entry.Name]
        if ($other -and $other.Value -cne $entry.Value) { return $false }
    }
    return $true
}

function Test-CTExcelAssetRedirect([uri]$Location) {
    $Location -and $Location.IsAbsoluteUri -and $Location.Scheme -eq 'https' -and
        $Location.IsDefaultPort -and -not $Location.UserInfo -and -not $Location.Fragment -and
        $Location.Host -in 'release-assets.githubusercontent.com','objects.githubusercontent.com','github-releases.githubusercontent.com'
}

function Invoke-CTExcelRequest([string]$Url, [int]$Limit, [switch]$Asset) {
    Add-Type -AssemblyName System.Net.Http -ErrorAction Stop
    $handler = [Net.Http.HttpClientHandler]::new()
    try {
        $handler.AllowAutoRedirect = $false
        $handler.UseCookies = $false
        $handler.UseDefaultCredentials = $false
        $handler.Credentials = $null
        # Keep credentials out of public requests and TLS settings local to this handler.
        $handler.Proxy = [Net.WebRequest]::GetSystemWebProxy()
        $handler.Proxy.Credentials = $null
        if ($PSVersionTable.PSVersion.Major -lt 6) { $handler.SslProtocols = [Security.Authentication.SslProtocols]::Tls12 }
        $client = [Net.Http.HttpClient]::new($handler, $false)
        $timer = [Diagnostics.Stopwatch]::StartNew()
        $deadline = [Threading.CancellationTokenSource]::new(240000)
        try {
            $client.Timeout = [TimeSpan]::FromMinutes(4)
            $client.DefaultRequestHeaders.UserAgent.ParseAdd('CTExcel-Campus-Split/1')
            for ($step = 0; $step -le 3; $step++) {
                $response = $client.GetAsync($Url, [Net.Http.HttpCompletionOption]::ResponseHeadersRead, $deadline.Token).GetAwaiter().GetResult()
                try {
                    $status = [int]$response.StatusCode
                    if ($status -in 301,302,303,307,308) {
                        $next = $response.Headers.Location
                        if (-not $Asset -or -not (Test-CTExcelAssetRedirect $next)) { throw '拒绝非官方重定向。' }
                        $Url = $next.AbsoluteUri
                        continue
                    }
                    if ($status -ne 200) { throw "GitHub HTTP $status" }
                    $length = $response.Content.Headers.ContentLength
                    if ($null -eq $length) { $length = -1 }
                    $stream = $response.Content.ReadAsStreamAsync().GetAwaiter().GetResult()
                    return ,(Read-CTExcelBytes $stream $Limit $length $timer)
                } finally { $response.Dispose() }
            }
            throw 'GitHub 重定向次数过多。'
        } finally { $deadline.Dispose(); $client.Dispose() }
    } finally { $handler.Dispose() }
}

function Get-CTExcelAsset($Assets, [string]$BaseUrl, [string]$Name, [int]$Limit) {
    $rows = @($Assets | Where-Object { $_.name -is [string] -and $_.name -eq $Name })
    if ($rows.Count -ne 1) { throw "发布信息中缺少唯一的 $Name。" }
    $asset = $rows[0]
    if ($asset.name -cne $Name -or $asset.state -isnot [string] -or $asset.state -cne 'uploaded' -or
        $asset.browser_download_url -isnot [string] -or $asset.browser_download_url -cne "$BaseUrl/$Name" -or
        ($asset.size -isnot [int] -and $asset.size -isnot [long]) -or $asset.size -lt 1 -or $asset.size -gt $Limit -or
        $asset.digest -isnot [string] -or $asset.digest -cnotmatch '\Asha256:[0-9a-f]{64}\z') { throw '发布文件信息不符合要求。' }
    return $asset
}

function Get-CTExcelRelease($Current) {
    $repo = 'Ghostdehole/CTExcel-Campus-Split'
    $name = 'CTExcel-Campus-Split.zip'
    $release = ConvertFrom-CTExcelJson (Invoke-CTExcelRequest "https://api.github.com/repos/$repo/releases/latest" 4MB)
    $tag = $release.tag_name
    if ($release.draft -isnot [bool] -or $release.draft -or $release.prerelease -isnot [bool] -or $release.prerelease -or
        $release.author.login -isnot [string] -or $release.author.login -cne 'github-actions[bot]' -or
        $tag -isnot [string] -or $tag -cnotmatch '\Asplit-[0-9]{12}-[0-9a-f]{12}-r[1-9][0-9]{0,17}\z' -or
        $release.assets -isnot [array]) { throw '发布信息不符合要求。' }
    # The build publishes the same sources.json inside and outside the ZIP.
    # The API already provides both digests, so no second asset transfer is needed.
    $baseUrl = "https://github.com/$repo/releases/download/$tag"
    $asset = Get-CTExcelAsset $release.assets $baseUrl $name 96MB
    $document = Get-CTExcelAsset $release.assets $baseUrl 'sources.json' 4MB
    # Avoid paying for an unchanged or older archive, even for a bundled copy
    # that only has the verified template and no original ZIP fingerprint.
    $run = [long]$tag.Substring($tag.LastIndexOf('-r') + 2)
    $date = [datetime]::ParseExact($tag.Substring(6,12), 'yyyyMMddHHmm', [Globalization.CultureInfo]::InvariantCulture)
    if ($Current -and ($run -le $Current.Run -or $date -lt $Current.SourceDate)) {
        if ($tag -cne $Current.Metadata.release -or $Current.SourcesDigest -cne $document.digest -or
            $Current.SourcesLength -ne $document.size -or ($Current.ArchiveDigest -and
            ($Current.ArchiveDigest -cne $asset.digest -or $Current.ArchiveLength -ne $asset.size))) {
            Write-Warning '远端版本较旧或与同版本缓存不一致，已保留本地规则。'
        }
        return
    }
    Write-Warning ('即将下载约 {0:N2} MiB（{1:N0} 字节）的规则包。下载使用 Windows 当前系统出口，手机热点或漫游流量可能计费。' -f ($asset.size / 1MB),$asset.size)
    $raw = Invoke-CTExcelRequest "$baseUrl/$name" $asset.size -Asset
    if ($raw.Length -ne $asset.size -or $asset.digest -cne ('sha256:' + (Get-CTExcelDigest $raw))) {
        throw '下载的规则包长度或 SHA-256 不匹配。'
    }
    $snapshot = Read-CTExcelArchive $raw $tag
    if ($snapshot.SourcesLength -ne $document.size -or $snapshot.SourcesDigest -cne $document.digest) {
        throw '包内规则来源与正式发布清单不一致。'
    }
    [pscustomobject]@{ Bytes=$raw; Snapshot=$snapshot }
}

function Get-CTExcelCachedSnapshot([string]$Path, $Current, [switch]$ForUpdate) {
    if ([IO.File]::Exists($Path)) {
        # A locked cache may be newer. Never treat an I/O failure as bad content
        # and replace it without first comparing its version under the writer lock.
        try { $bytes = Read-CTExcelFile $Path 96MB }
        catch [IO.InvalidDataException] { Write-Warning '缓存的规则包大小无效，已忽略。'; return $Current }
        catch {
            if ($ForUpdate -or -not $Current) { throw '暂时无法读取缓存的规则包，请稍后重试。' }
            Write-Warning '暂时无法读取缓存的规则包，继续使用内置规则。'
            return $Current
        }
        try {
            # Recheck the fingerprint under the lock without decoding an unchanged template twice.
            $digest = 'sha256:' + (Get-CTExcelDigest $bytes)
            if ($Current -and $Current.ArchiveDigest -ceq $digest) { return $Current }
            $saved = Read-CTExcelArchive $bytes
            $saved.ArchiveDigest = $digest
            $saved.ArchiveLength = $bytes.Length
            if (Test-CTExcelNewer $saved $Current) { return $saved }
        } catch { Write-Warning '缓存的规则包无法通过校验，已忽略。' }
    }
    return $Current
}

function Save-CTExcelRelease([string]$Path, $Package, $Current) {
    $dir = [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($Path))
    if ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw '缓存目录不能是链接。' }
    $lockPath = [IO.Path]::Combine($dir.FullName, 'update.lock')
    $temp = [IO.Path]::Combine($dir.FullName, [guid]::NewGuid().ToString('N') + '.tmp')
    for ($attempt = 0; ; $attempt++) {
        try { $lock = [IO.File]::Open($lockPath, 'OpenOrCreate', 'ReadWrite', 'None'); break }
        catch [IO.IOException] {
            if ($attempt -ge 20) { throw }
            Start-Sleep -Milliseconds 100
        }
    }
    try {
        # Another generator may have installed a newer release during our download.
        $best = Get-CTExcelCachedSnapshot $Path $Current -ForUpdate
        if (-not (Test-CTExcelNewer $Package.Snapshot $best)) {
            if ($Package.Snapshot.Metadata.release -cne $best.Metadata.release -or
                $Package.Snapshot.SourcesDigest -cne $best.SourcesDigest) {
                Write-Warning '下载版本较旧或与同版本本地规则冲突，已保留现有规则。'
            }
            return $best
        }
        $outFile = [IO.File]::Open($temp, 'CreateNew', 'Write', 'None')
        try {
            $outFile.Write($Package.Bytes, 0, $Package.Bytes.Length)
            $outFile.Flush($true)
        } finally { $outFile.Dispose() }
        if ([IO.File]::Exists($Path)) {
            [IO.File]::Replace($temp, $Path, [System.Management.Automation.Language.NullString]::Value)
        } else { [IO.File]::Move($temp, $Path) }
        return $Package.Snapshot
    } finally {
        $lock.Dispose()
        if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) }
    }
}

function Get-CTExcelSnapshot {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Root, [switch]$Refresh)
    $base = [IO.Path]::GetFullPath($Root)
    $sources = [IO.Path]::Combine($base, 'data', 'sources.json')
    $rules = [IO.Path]::Combine($base, 'data', 'rules.template')
    $cache = [IO.Path]::Combine($base, '.rules-cache', 'current.zip')
    $bundled = [IO.File]::Exists($sources) -or [IO.File]::Exists($rules)
    $best = $null
    if ($bundled) {
        try { $best = Read-CTExcelSnapshotData (Read-CTExcelFile $sources 4MB) (Read-CTExcelFile $rules 256MB) }
        catch { Write-Warning '内置规则缺失或校验失败，已忽略。' }
    }
    $best = Get-CTExcelCachedSnapshot $cache $best
    if ($Refresh) {
        try {
            $package = Get-CTExcelRelease $best
            if ($package) { $best = Save-CTExcelRelease $cache $package $best }
        } catch {
            # Never print a temporary signed redirect or exception containing one.
            if (-not $best) { throw '无法获取或保存已校验的规则包。请检查网络、目录写入权限，或下载完整的正式发行包。' }
            Write-Warning '更新规则失败，继续使用本地已校验的版本。'
        }
    }
    if (-not $best) { throw '未找到有效的本地规则。请在合适的网络下运行 Update-Rules.cmd，或下载并解压完整的正式发行包。' }
    [pscustomobject]@{ Template=[Text.Encoding]::UTF8.GetString($best.TemplateBytes); Metadata=$best.Metadata }
}
