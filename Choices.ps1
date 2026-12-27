# Offline generation. Read only validated IDs and fixed routing targets.
function Write-CTExcelCoverageWarning($Option) {
    if (-not $Option.covered_by) { return }
    $first = @($Option.covered_by | Select-Object -First 3) -join '、'
    Write-Warning ("{0} 已被更早命中的规则完全覆盖。单独选择此项不会改变已有分流。优先规则包括 {1}。" -f $Option.id,$first)
}

function Show-CTExcelRules {
    [CmdletBinding()]
    param([object[]]$Options, [string]$FindRule)
    $found = @($Options | Where-Object {
        ($_.id + ' ' + $_.title).IndexOf($FindRule,[StringComparison]::OrdinalIgnoreCase) -ge 0
    })
    $found | Select-Object id,title,current,@{n='via';e={$_.via -join ' / '}} | Format-Table -AutoSize -Wrap
    foreach ($option in $found) { Write-CTExcelCoverageWarning $option }
}

function Get-CTExcelBoundaryUtc($Value) {
    # Windows PowerShell may deserialize a UTC timestamp into a DateTime.
    # Reject timezone-free strings rather than guessing the machine's timezone.
    if ($Value -is [datetime]) { return $Value.ToUniversalTime() }
    if ($Value -is [DateTimeOffset]) { return $Value.UtcDateTime }
    if ($Value -isnot [string] -or $Value -cnotmatch '\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,7})?Z\z') { return }
    $stamp = [DateTimeOffset]::MinValue
    if ([DateTimeOffset]::TryParse($Value, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$stamp)) {
        return $stamp.UtcDateTime
    }
}

function Select-CTExcelProfile {
    [CmdletBinding()]
    param([string]$Template, $Selection, [string]$Rules, [switch]$ActiveOnly,
          [datetime]$Now = [DateTime]::UtcNow, [switch]$Rebuild)

    if (-not $ActiveOnly -and -not $Rules -and -not $Rebuild) { return $Template }
    if (-not $Selection.plan -or -not $Selection.options) { throw '规则目录缺失，请更新生成器与规则包。' }
    $targets = @{ campus='校园网'; hotspot='CTExcel热点'; reject='REJECT' }
    $servers = @{ '校园网'='campus_public'; 'CTExcel热点'='roaming'; '校园网内网'='campus_internal'; 'REJECT'='blocked' }
    $available = @{}
    foreach ($opt in $Selection.options) {
        if ($available.ContainsKey($opt.id)) { throw "规则 ID 重复 $($opt.id)" }
        $available[$opt.id] = $opt
    }
    $pick = @{}
    foreach ($item in (($Rules -replace '(?m)^[ \t]*#[^\r\n]*','') -split '[,\r\n]')) {
        $item = $item.Trim()
        if (-not $item -or $item.StartsWith('#')) { continue }
        if ($item -notmatch '^([A-Za-z0-9_!@.:-]+)\s*=\s*(campus|hotspot|reject)$') {
            throw "格式错误 $item，请按规则目录填写 ID=campus、ID=hotspot 或 ID=reject。"
        }
        $id = $Matches[1]
        $direction = $Matches[2].ToLowerInvariant()
        if ($pick.ContainsKey($id)) { throw "重复设定 $id" }
        if (-not $available.ContainsKey($id)) { throw "找不到或不允许修改 $id。请核对规则目录，固定保护不能修改。" }
        if ($direction -notin $available[$id].via) { throw "$id 不支持 $direction。" }
        $pick[$id] = $direction
    }
    foreach ($pair in $Selection.exclusive) {
        if ($pick.ContainsKey($pair[0]) -and $pick.ContainsKey($pair[1])) {
            throw "两项规则互斥，请只选择一项。$($pair -join ' / ')"
        }
    }
    foreach ($pair in $Selection.aliases) {
        if ($pick.ContainsKey($pair[0]) -and $pick.ContainsKey($pair[1]) -and $pick[$pair[0]] -ne $pick[$pair[1]]) {
            throw "同一服务选择了不同出口，请只设置其中一项。$($pair -join ' / ')"
        }
    }
    $instant = $Now.ToUniversalTime()
    $timed = 'ext:phishing-active','ext:gateway-threat-ipv4','ext:threat-mini','ext:threat-medium','ext:balanced-combined'
    foreach ($key in @($pick.Keys)) {
        $entry = $available[$key]
        Write-CTExcelCoverageWarning $entry
        if ($key -notin $timed -and -not $entry.expires -and -not $entry.source_utc) { continue }
        $start = Get-CTExcelBoundaryUtc $entry.source_utc
        $until = Get-CTExcelBoundaryUtc $entry.expires
        if (-not $start -or -not $until -or $start -ge $until) {
            $reason = '缺少有效的起止时间，请更新规则包'
        } elseif ($instant -lt $start) {
            $reason = "尚未生效，请检查系统时间"
        } elseif ($instant -ge $until) {
            $reason = '已过期'
        } else {
            Write-Warning ("{0} 有效期为 {1:u} 至 {2:u}，静态 YAML 不会自行过期。请及时更新、重新生成和导入。" -f $key,$start,$until)
            continue
        }
        $pick.Remove($key)
        $after = @($entry.fallback | Where-Object { $_ })
        $expected = if ($key -eq 'ext:balanced-combined') { 'ext:global-pro,ext:cn-app-lite' } else { '' }
        if (($after -join ',') -cne $expected) { throw '不支持当前有效期回退策略。' }
        foreach ($fallback in $after) {
            if (-not $available.ContainsKey($fallback) -or 'reject' -notin $available[$fallback].via) {
                throw '不支持当前有效期回退策略。'
            }
            $pick[$fallback] = 'reject'
        }
        $replacement = if ($after.Count) { "改用 $($after -join ' ')。" } else { '' }
        Write-Warning "$key $reason，已跳过。$replacement"
    }

    $ip = @{}
    foreach ($key in $Selection.ip) { $ip[$key] = $true }
    # These opt-ins precede their real-IP platform rules. The bundle tests
    # check that every domain still belongs to GitHub or GitHub Copilot.
    $realNames = 'geosite-github','geosite-github-copilot','ext:dev-github','ext:ai-copilot'
    $changed = @{}
    $before = @{}
    foreach ($entry in $Selection.options) {
        if (-not $pick.ContainsKey($entry.id)) { continue }
        $route = $targets[$pick[$entry.id]]
        foreach ($part in $entry.parts) {
            if ($part -cnotmatch '^[a-z0-9_-]+$') { throw '规则集名称不合法。' }
            if ($entry.anchor) {
                if (-not $before.ContainsKey($entry.anchor)) { $before[$entry.anchor] = [Collections.Generic.List[object]]::new() }
                $before[$entry.anchor].Add([pscustomobject]@{
                    provider=$part; route=$route
                    lookup=($entry.id -like 'geoip-*' -or $entry.id -eq 'extra:cn-bgp-agreement')
                    real=($route -eq 'REJECT' -or $entry.id -in $realNames)
                })
            } else {
                $changed[$part] = $route
            }
        }
    }
    $enabled = [Collections.Generic.List[object]]::new()
    foreach ($slot in $Selection.plan) {
        if ($slot.ports) { $enabled.Add($slot); continue }
        $key = $slot.provider
        if ($before.ContainsKey($key)) { $enabled.AddRange($before[$key]); $before.Remove($key) }
        if ($changed.ContainsKey($key)) {
            $route = $changed[$key]
            $enabled.Add([pscustomobject]@{
                provider=$key; route=$route; lookup=$slot.lookup
                real=($route -eq 'REJECT' -or ($slot.real -and $slot.route -ne 'REJECT'))
            })
            $changed.Remove($key)
        } else { $enabled.Add($slot) }
    }
    if ($changed.Count -or $before.Count) { throw '找不到预期的规则位置，请更新规则包。' }
    $boundary = $Template.IndexOf("rule-providers:", [StringComparison]::Ordinal)
    if ($boundary -lt 1 -or $Template[$boundary-1] -ne [char]10) { throw '缺少完整的内联规则。' }
    $head = $Template.Substring(0, $boundary)
    # Normalize only the header. Preserve the selected inline payloads byte
    # for byte, including the original Windows or Unix line endings.
    $lineEnd = if ($head.Contains("`r`n")) { "`r`n" } else { "`n" }
    $head = $head.Replace("`r`n", "`n")
    $used = @{}
    $anchors = @{}
    $dns = [Collections.Generic.List[string]]::new()
    $filters = [Collections.Generic.List[string]]::new()
    $initial = [Collections.Generic.List[string]]::new()
    $late = [Collections.Generic.List[string]]::new()
    foreach ($slot in $enabled) {
        $target = $slot.route
        if (-not $servers.ContainsKey($target)) { throw '不支持的出口。' }
        if ($slot.ports) {
            foreach ($n in $slot.ports) {
                if ($n -notmatch '^[0-9]{1,5}$' -or [int]$n -notin 853,3478,5349,19302,19303,19304,19305,19306,19307,19308,19309) {
                    throw "不支持的端口 $n"
                }
                $initial.Add("  - DST-PORT,$n,$target")
            }
            continue
        }
        $key = $slot.provider
        if ($key -cnotmatch '^[a-z0-9_-]+$' -or $used.ContainsKey($key)) { throw "内联规则集重复或无效 $key" }
        $used[$key] = $true
        $row = "  - RULE-SET,$key,$target"
        if ($ip.ContainsKey($key)) {
            $initial.Add($row + ',no-resolve')
            if ($slot.lookup) { $late.Add($row) }
            continue
        }
        $initial.Add($row)
        $server = $servers[$target]
        $mode = if ($slot.real) { 'real-ip' } else { 'fake-ip' }
        $filters.Add("    - 'RULE-SET,$key,$mode'")
        $ref = "    'rule-set:$key': "
        if ($anchors.ContainsKey($server)) { $dns.Add($ref + '*' + $server) }
        else {
            $anchors[$server] = $true
            $dns.Add($ref + '&' + $server)
            if ($server -eq 'blocked') { $dns.Add("      - 'rcode://name_error'") }
            else { $dns.Add('# @' + $server + '@') }
        }
    }
    function Set-CTExcelSection([string]$Start, [string]$End, $Lines) {
        $i = $head.IndexOf($Start + [char]10, [StringComparison]::Ordinal)
        if ($i -lt 0) { throw "模板不匹配 $Start" }
        $i += $Start.Length + 1
        $j = $head.IndexOf($End, $i, [StringComparison]::Ordinal)
        if ($j -lt $i) { throw "模板不匹配 $End" }
        return $head.Substring(0,$i) + ($Lines -join [char]10) + [char]10 + $head.Substring($j)
    }
    $head = Set-CTExcelSection '  fake-ip-filter:' '    - MATCH,fake-ip' $filters
    $head = Set-CTExcelSection '  nameserver-policy:' ([char]10 + 'sniffer:') $dns
    $head = Set-CTExcelSection '# @local@' '# @unsupported@' $initial
    $head = Set-CTExcelSection '  # 未知域名最后才按真实 IP 判断归属。' '  - MATCH,CTExcel热点' $late
    if ($lineEnd -eq "`r`n") { $head = $head.Replace("`n", $lineEnd) }
    if (-not $ActiveOnly) { return $head + $Template.Substring($boundary) }

    $matchesList = [regex]::new('(?m)^  ([a-z0-9_-]+):\r?$').Matches($Template, $boundary)
    $out = [Text.StringBuilder]::new($head)
    [void]$out.Append('rule-providers:').Append($lineEnd)
    for ($i = 0; $i -lt $matchesList.Count; $i++) {
        $match = $matchesList[$i]
        if (-not $used.ContainsKey($match.Groups[1].Value)) { continue }
        $end = if ($i+1 -lt $matchesList.Count) { $matchesList[$i+1].Index } else { $Template.Length }
        [void]$out.Append($Template.Substring($match.Index,$end-$match.Index))
        $used.Remove($match.Groups[1].Value)
    }
    if ($used.Count) { throw '所选规则缺少有效的内联数据。' }
    return $out.ToString()
}
