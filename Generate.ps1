[CmdletBinding()]
param(
    [string]$CampusInterfaceAlias,
    [string]$RoamingInterfaceAlias,
    [string]$OutputPath,
    [switch]$UpdateRules,
    [switch]$CheckLinks,
    [switch]$ActiveOnly,
    [string]$Rules,
    [string]$FindRule
)

$ErrorActionPreference = 'Stop'

function Get-PortableCidr {
    param([System.Net.IPAddress]$Address, [int]$Length)
    if (-not $Address -or $Length -le 0) { return }
    $bytes = $Address.GetAddressBytes()
    if ($Length -gt 8 * $bytes.Length) { return }
    for ($i = 0; $i -lt $bytes.Length; $i++) {
        $bits = [Math]::Max(0, [Math]::Min(8, $Length - (8 * $i)))
        $bytes[$i] = $bytes[$i] -band (256 - (1 -shl (8 - $bits)))
    }
    $network = [System.Net.IPAddress]::new($bytes)
    return ('{0}/{1}' -f $network.IPAddressToString, $Length)
}

function Select-PortableUplinks {
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Interfaces,
          [string]$CampusInterfaceAlias, [string]$RoamingInterfaceAlias)
    $ready = @($Interfaces | Where-Object {
        $_ -and $_.index -gt 0 -and -not [string]::IsNullOrWhiteSpace($_.alias) -and
        -not ($_.PSObject.Properties['isVirtual'] -and $_.isVirtual) -and
        ($_.hasIPv4InternetRoute -or $_.hasIPv6InternetRoute)
    })
    $found = @{}
    $descriptions = @($ready | Where-Object { $_.isPhysical -or $_.canSelectManually } | ForEach-Object { '{0} (#{1}, {2})' -f $_.alias, $_.index, $_.type }) -join ', '
    foreach ($role in 'campus','roaming') {
        $requested = if ($role -eq 'campus') { $CampusInterfaceAlias } else { $RoamingInterfaceAlias }
        if (-not $requested) { continue }
        $match = @($ready | Where-Object { $_.alias -eq $requested -and ($_.isPhysical -or $_.canSelectManually) })
        if ($match.Count -ne 1) {
            $label = if ($role -eq 'campus') { '校园网' } else { '热点' }
            throw "接口 '$requested' 不可用于$label。请确认它是已连接的独立物理网卡，并具有可用的默认路由。可选接口：$descriptions"
        }
        $found[$role] = $match[0]
    }
    foreach ($role in 'campus','roaming') {
        if ($found.ContainsKey($role)) { continue }
        $type = if ($role -eq 'campus') { 'ethernet' } else { 'wifi' }
        $used = @($found.Values | ForEach-Object { $_.index })
        $eligible = @($ready | Where-Object { $_.isPhysical -and $_.type -eq $type -and $used -notcontains $_.index })
        if ($eligible.Count -ne 1) {
            $flag = if ($role -eq 'campus') { '-CampusInterfaceAlias' } else { '-RoamingInterfaceAlias' }
            throw "找到 $($eligible.Count) 个适用的 $type 接口。请连接校园网和热点，或用 $flag 指定准确的网卡名称。可选接口：$descriptions"
        }
        $found[$role] = $eligible[0]
    }
    if ($found.campus.index -eq $found.roaming.index -or $found.campus.alias -eq $found.roaming.alias) {
        throw '校园网和热点必须使用两张不同的物理网卡。'
    }
    [pscustomobject]@{ campus=$found.campus; roaming=$found.roaming }
}

function Get-PortableNetworkFacts {
    [CmdletBinding()]
    param([string]$CampusInterfaceAlias, [string]$RoamingInterfaceAlias)

    $drivers = @{}
    $key = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}'
    foreach ($entry in @(Get-ChildItem -LiteralPath $key -ErrorAction SilentlyContinue | Where-Object PSChildName -match '^\d{4}$')) {
        $d = Get-ItemProperty -LiteralPath $entry.PSPath -ErrorAction SilentlyContinue
        if ($d -and $d.PSObject.Properties['NetCfgInstanceId']) {
            $drivers[[string]$d.NetCfgInstanceId] = $d
        }
    }
    $hardware = @{}
    try {
        foreach ($a in @(Get-NetAdapter -IncludeHidden -ErrorAction Stop)) {
            $hardware[[string]$a.ifIndex] = $a
        }
    } catch { }  # .NET and the read-only NDIS class registry also work without CIM.

    # Both route readers must prove an active default with a usable next hop.
    # In particular, netsh also prints an adapter name for an on-link route.
    function Add-PortableGateway([hashtable]$Table, [int]$Family, $IfIndex, [string]$Via) {
        $idx = 0
        $hop = $null
        if (-not [int]::TryParse([string]$IfIndex, [ref]$idx) -or $idx -le 0 -or
            -not [Net.IPAddress]::TryParse($Via, [ref]$hop) -or [Net.IPAddress]::IsLoopback($hop)) { return }
        $bytes = $hop.GetAddressBytes()
        if ($Family -eq 4) {
            if ($bytes.Length -ne 4 -or $Via -notmatch '^\d{1,3}(\.\d{1,3}){3}$' -or
                $bytes[0] -eq 0 -or $bytes[0] -ge 224 -or ($bytes[0] -eq 169 -and $bytes[1] -eq 254)) { return }
        } else {
            if ($bytes.Length -ne 16 -or $hop.Equals([Net.IPAddress]::IPv6Any) -or
                $hop.IsIPv6Multicast -or $hop.IsIPv4MappedToIPv6 -or
                ($hop.ScopeId -ne 0 -and -not $hop.IsIPv6LinkLocal)) { return }
            if ($hop.IsIPv6LinkLocal) {
                if ($hop.ScopeId -ne 0 -and $hop.ScopeId -ne $idx) { return }
                $hop.ScopeId = $idx
            }
        }
        $value = $hop.ToString()
        if (-not $Table.ContainsKey($idx)) { $Table[$idx] = @() }
        if ($Table[$idx] -notcontains $value) { $Table[$idx] += $value }
    }

    $routes = @{ 4=@{}; 6=@{} }
    foreach ($family in 4,6) {
        $target = if ($family -eq 4) { '0.0.0.0/0' } else { '::/0' }
        try {
            $active = @(Get-NetRoute -AddressFamily "IPv$family" -PolicyStore ActiveStore -ErrorAction Stop)
            foreach ($r in $active) {
                if ($r.DestinationPrefix -ne $target -or $r.State -in 'Dead','Unreachable','Invalid') { continue }
                Add-PortableGateway $routes[$family] $family $r.InterfaceIndex $r.NextHop
            }
            continue
        } catch {
            # CIM may be unavailable to a non-administrator.
            $routes[$family] = @{}
        }
        $read = $false
        try {
            $lines = @(& "$env:SystemRoot\System32\netsh.exe" interface "ipv$family" show route store=active 2>$null)
            if ($LASTEXITCODE -eq 0) {
                foreach ($line in $lines) {
                    if ($line -notmatch '(?:^|\s)(?<prefix>[0-9a-fA-F:.]+/[0-9]+)\s+(?<idx>[0-9]+)\s+(?<via>.+?)\s*$') { continue }
                    $read = $true
                    if ($Matches.prefix -eq $target) {
                        Add-PortableGateway $routes[$family] $family $Matches.idx $Matches.via.Trim()
                    }
                }
            }
        } catch { $read = $false }
        if (-not $read) {
            $routes[$family] = @{}
            Write-Warning "无法读取 IPv$family 活动路由表。将跳过该地址族，请检查 Get-NetRoute 或 netsh 是否可用。"
        }
    }
    try { $nics = [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() }
    catch { throw '无法枚举网络接口，请检查 Windows 网络服务后重试。' }
    $facts = @(foreach ($nic in $nics) {
        $ifType = [int]$nic.NetworkInterfaceType
        if ($nic.OperationalStatus -ne 'Up' -or $ifType -notin 6,26,62,69,71,117,243,244) { continue }
        try { $props = $nic.GetIPProperties() }
        catch { continue }  # The adapter may have disconnected during enumeration.
        $index4 = $null
        $index6 = $null
        try { $index4 = $props.GetIPv4Properties().Index } catch { }
        try { $index6 = $props.GetIPv6Properties().Index } catch { }
        $index4 = [int]$index4
        $index6 = [int]$index6
        $index = if ($index4 -gt 0) { $index4 } else { $index6 }
        if ($index -le 0) { continue }

        $driver = $drivers[[string]$nic.Id]
        $adapter = $hardware[[string]$index]
        $flags = 0
        $component = ''
        if ($driver -and $driver.PSObject.Properties['Characteristics']) { $flags = [int]$driver.Characteristics }
        if ($driver -and $driver.PSObject.Properties['ComponentId']) { $component = [string]$driver.ComponentId }
        $software = [string]$nic.Description + ' ' + $component
        # Reject known virtual drivers even when they advertise an Ethernet
        # medium or a physical flag. Their subnets must not bypass the TUN.
        if (($flags -band 1) -ne 0 -or ($adapter -and ($adapter.Virtual -or $adapter.HardwareInterface -eq $false)) -or
            $software -match 'wintun|wireguard|openvpn|tap[- ]windows|tap0901|tailscale|zerotier|sing[- ]?tun|sangfor|vpn|tunnel|virtual|vmnet|vmware|hyper-v|vethernet|loopback|vwifimp') { continue }
        $physical = (($flags -band 4) -ne 0) -or ($adapter -and $adapter.HardwareInterface) -or
                    ($component -match '^(PCI|USB|PCMCIA|SD)\\')
        $type = if ($ifType -eq 71) {'wifi'} elseif ($ifType -in 6,26,62,69,117) {'ethernet'} else {'other'}
        $unicast = @($props.UnicastAddresses | Where-Object {
            $_.DuplicateAddressDetectionState -notin 'Tentative','Duplicate','Invalid'
        })
        $subnetRows = @()
        $addresses4 = @()
        $globals6 = @()
        foreach ($uc in $unicast) {
            $addr = $uc.Address
            $bytes = $addr.GetAddressBytes()
            if ([System.Net.IPAddress]::IsLoopback($addr)) { continue }
            $length = $uc.PrefixLength
            $cidr = Get-PortableCidr $addr $length
            if (-not $cidr) { continue }
            if ($bytes.Length -eq 4) {
                if ($bytes[0] -eq 0 -or $bytes[0] -ge 224 -or ($bytes[0] -eq 169 -and $bytes[1] -eq 254)) { continue }
                $addresses4 += $addr.IPAddressToString
            } else {
                if ($addr.IsIPv6LinkLocal -or $addr.IsIPv6Multicast -or $addr.Equals([System.Net.IPAddress]::IPv6Any)) { continue }
                if (($bytes[0] -band 224) -eq 32 -and -not ($bytes[0] -eq 32 -and $bytes[1] -eq 1 -and $bytes[2] -eq 13 -and $bytes[3] -eq 184)) {
                    $globals6 += $addr.IPAddressToString
                }
            }
            $subnetRows += [pscustomobject]@{ cidr=$cidr; address=$addr; length=$length; bytes=$bytes.Length }
        }
        if (-not $subnetRows.Count) { continue }
        $networks = @($subnetRows | Where-Object {
            $row=$_
            -not @($subnetRows | Where-Object {
                $_.bytes -eq $row.bytes -and $_.length -lt $row.length -and
                (Get-PortableCidr $row.address $_.length) -eq $_.cidr
            }).Count
        } | ForEach-Object { $_.cidr } | Sort-Object -Unique)

        $gw4 = @($routes[4][$index4] | Where-Object { $_ -and $addresses4 -notcontains $_ })
        # A local link-local address is not a next hop, even with a different scope spelling.
        $own6 = @($unicast | Where-Object { $_.Address.AddressFamily -eq 'InterNetworkV6' } |
            ForEach-Object { $_.Address.ToString().Split('%')[0] })
        $gw6 = @($routes[6][$index6] | Where-Object { $_ -and $own6 -notcontains $_.Split('%')[0] })
        $dns4=@()
        $dns6=@()
        foreach ($ns in $props.DnsAddresses) {
            if ($ns.AddressFamily -eq 'InterNetwork') {
                if (-not $ns.Equals([System.Net.IPAddress]::Any)) { $dns4 += $ns.IPAddressToString }
            } elseif ($ns.AddressFamily -eq 'InterNetworkV6' -and -not $ns.Equals([System.Net.IPAddress]::IPv6Any) -and
                      $ns.IPAddressToString -notmatch '^fec0:0:0:ffff::[123](%\d+)?$') {
                if ($ns.IsIPv6LinkLocal) {
                    if ($index6 -le 0 -or ($ns.ScopeId -ne 0 -and $ns.ScopeId -ne $index6)) { continue }
                    $ns = [Net.IPAddress]::new($ns.GetAddressBytes(), [long]$index6)
                }
                $dns6 += $ns.ToString()
            }
        }
        $dns4 = @($dns4 | Select-Object -Unique)
        $dns6 = @($dns6 | Select-Object -Unique)
        [pscustomobject]@{
            alias=$nic.Name; index=$index; index6=$index6; type=$type; isPhysical=[bool]$physical
            canSelectManually=[bool]($physical -or (-not $driver -and -not $adapter))
            ipv4Address=($addresses4 | Select-Object -First 1); ipv4Addresses=$addresses4
            gateway=($gw4 | Select-Object -First 1); ipv4Gateways=$gw4; ipv6Gateways=$gw6
            dns=@($dns4 + $dns6); dns4=$dns4; dns6=$dns6; localSubnets=$networks
            hasIPv4InternetRoute=[bool]($gw4.Count -and $addresses4.Count)
            hasIPv6InternetRoute=[bool]($gw6.Count -and $globals6.Count); globalIPv6Addresses=$globals6
        }
    })
    $chosen = Select-PortableUplinks -Interfaces $facts -CampusInterfaceAlias $CampusInterfaceAlias -RoamingInterfaceAlias $RoamingInterfaceAlias
    [pscustomobject]@{
        campus=$chosen.campus; roaming=$chosen.roaming; interfaces=$facts
        localSubnets=@($facts | ForEach-Object { $_.localSubnets } | Sort-Object -Unique)
    }
}

function ConvertTo-PortableProfile {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Template, [Parameter(Mandatory)]$Facts)

    function Read-Prefix([string]$Text) {
        $parts = $Text.Split('/')
        $ip = $null
        $length = 0
        if ($parts.Count -ne 2 -or -not [Net.IPAddress]::TryParse($parts[0], [ref]$ip) -or
            -not [int]::TryParse($parts[1], [ref]$length)) { throw "无效的网络前缀：$Text" }
        $bytes = $ip.GetAddressBytes()
        if ($length -le 0 -or $length -gt ($bytes.Length * 8)) { throw "无效的直连网络前缀：$Text" }
        for ($n = 0; $n -lt $bytes.Length; $n++) {
            $bits = [Math]::Max(0, [Math]::Min(8, $length - 8 * $n))
            $bytes[$n] = $bytes[$n] -band ((255 -shl (8 - $bits)) -band 255)
        }
        [PSCustomObject]@{ Bytes = $bytes; Bits = $length; Cidr = ([Net.IPAddress]::new($bytes)).ToString() + '/' + $length }
    }
    function Test-PrefixOverlap($Left, $Right) {
        if ($Left.Bytes.Length -ne $Right.Bytes.Length) { return $false }
        $bits = [Math]::Min($Left.Bits, $Right.Bits)
        for ($n = 0; 8 * $n -lt $bits; $n++) {
            $mask = (255 -shl (8 - [Math]::Min(8, $bits - 8 * $n))) -band 255
            if (($Left.Bytes[$n] -band $mask) -ne ($Right.Bytes[$n] -band $mask)) { return $false }
        }
        return $true
    }
    function Get-PrefixList($List) {
        foreach ($item in @($List | Where-Object { $_ } | Select-Object -Unique)) { Read-Prefix $item }
    }
    function Select-FakePool([string[]]$Candidates, $Local) {
        foreach ($value in $Candidates) {
            $prefix = Read-Prefix $value
            if (-not @($Local | Where-Object { Test-PrefixOverlap $prefix $_ }).Count) { return $value }
        }
        throw "本地直连网段与全部候选 TUN 虚拟地址池重叠：$($Candidates -join '、')。"
    }
    function Quote-Yaml([string]$Text) {
        if ([string]::IsNullOrWhiteSpace($Text) -or $Text -match '[\x00-\x1f\x7f\u0085\u2028\u2029]') { throw '网卡名或配置值包含空值或控制字符。' }
        return "'" + $Text.Replace("'", "''") + "'"
    }
    function Find-IP([string]$Address) {
        $ip = $null
        if ([Net.IPAddress]::TryParse($Address, [ref]$ip)) { return $ip }
    }
    function Has-IPv4($Nic) {
        if ($Nic.PSObject.Properties['hasIPv4InternetRoute'] -and $Nic.hasIPv4InternetRoute -ne $true) { return $false }
        return (@($Nic.ipv4Addresses | Where-Object { $_ }).Count -gt 0 -and @($Nic.ipv4Gateways | Where-Object { $_ }).Count -gt 0)
    }
    function Has-IPv6($Nic) {
        if ($Nic.hasIPv6InternetRoute -ne $true -or -not @($Nic.ipv6Gateways | Where-Object { $_ }).Count) { return $false }
        foreach ($value in @($Nic.globalIPv6Addresses)) {
            $ip = Find-IP $value
            if ($ip -and $ip.GetAddressBytes().Length -eq 16 -and ($ip.GetAddressBytes()[0] -band 224) -eq 32) { return $true }
        }
        return $false
    }
    function New-DnsInfo([string]$Value, $Nic, [object[]]$FakePools) {
        $ip = Find-IP $Value
        if (-not $ip -or [Net.IPAddress]::IsLoopback($ip)) { return }
        $b = $ip.GetAddressBytes()
        $v6 = $b.Length -eq 16
        if ($v6) {
            if ($ip.Equals([Net.IPAddress]::IPv6Any) -or $ip.IsIPv6Multicast -or $ip.IsIPv4MappedToIPv6 -or $ip.ToString() -match '^fec0:0:0:ffff::[123](%\d+)?$') { return }
        } elseif ($b[0] -eq 0 -or $b[0] -ge 224) { return }
        $plain = [Net.IPAddress]::new($b).ToString()
        $prefix = Read-Prefix ($plain + $(if ($v6) { '/128' } else { '/32' }))
        foreach ($pool in $FakePools) { if (Test-PrefixOverlap $pool $prefix) { return } }
        $private = if ($v6) { $ip.IsIPv6LinkLocal -or ($b[0] -band 254) -eq 252 } else {
            $b[0] -eq 10 -or ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or
            ($b[0] -eq 192 -and $b[1] -eq 168) -or ($b[0] -eq 100 -and ($b[1] -band 192) -eq 64) -or
            ($b[0] -eq 169 -and $b[1] -eq 254)
        }
        if ($v6 -and $ip.IsIPv6LinkLocal) {
            $index = [long]$Nic.index6
            if ($index -le 0) { $index = [long]$Nic.index }
            if ($index -le 0 -or ($ip.ScopeId -ne 0 -and $ip.ScopeId -ne $index)) { return }
            $plain += '%25' + $index
        }
        $endpoint = if ($v6) { 'udp://[' + $plain + ']:53' } else { $plain }
        [PSCustomObject]@{ Address = $ip.ToString(); Endpoint = $endpoint; Private = [bool]$private; IPv6 = $v6 }
    }
    function Replace-Section([string]$Text, [string]$Pattern, [string]$Replacement) {
        $re = [regex]::new($Pattern, [Text.RegularExpressions.RegexOptions]::Multiline)
        if ($re.Matches($Text).Count -ne 1) { throw "配置模板与生成器版本不匹配：$Pattern" }
        return $re.Replace($Text, [Text.RegularExpressions.MatchEvaluator]{param($match) $Replacement})
    }

    $providerStart = $Template.IndexOf("rule-providers:", [StringComparison]::Ordinal)
    if ($providerStart -le 0 -or $Template[$providerStart - 1] -ne [char]10) { throw '配置模板缺少内联规则库。' }
    $lineEnd = if ($Template.Contains("`r`n")) { "`r`n" } else { "`n" }
    $body = $Template.Substring(0, $providerStart).Replace("`r`n", "`n")
    $campus = $Facts.campus
    $roam = $Facts.roaming
    if (-not $campus -or -not $roam -or $campus.alias -eq $roam.alias -or $campus.index -eq $roam.index) { throw '校园网和热点需要两个不同的已连接接口。' }
    $campusAlias = Quote-Yaml ([string]$campus.alias)
    $roamAlias = Quote-Yaml ([string]$roam.alias)
    $campV4 = Has-IPv4 $campus
    $campV6 = Has-IPv6 $campus
    $roamV4 = Has-IPv4 $roam
    $roamV6 = Has-IPv6 $roam
    if ((-not $campV4 -and -not $campV6) -or (-not $roamV4 -and -not $roamV6)) { throw '所选两张网卡都需要可用的 IPv4 默认路由，或全局 IPv6 地址及 IPv6 默认路由。' }
    $campRanges = @(Get-PrefixList $campus.localSubnets)
    $roamRanges = @(Get-PrefixList $roam.localSubnets)
    foreach ($left in $campRanges) {
        foreach ($right in $roamRanges) {
            if (Test-PrefixOverlap $left $right) {
                throw "校园网 $($left.Cidr) 和热点 $($right.Cidr) 的直连地址重叠。请更改其中一端的局域网网段后重试。"
            }
        }
    }
    $otherRanges = @(Get-PrefixList @($Facts.localSubnets | Where-Object { $_ }))
    $local = @(@($campRanges + $roamRanges + $otherRanges) | Sort-Object -Property Cidr -Unique)
    $fake4 = Select-FakePool @('198.18.0.1/16', '198.19.0.1/16') $local
    $fake6 = Select-FakePool @('fdfe:dcba:9876::1/64', 'fd92:dfa8:86e3::1/64', 'fdd1:5c46:3c3b::1/64') $local
    $body = $body.Replace('198.18.0.1/16', $fake4).Replace('fdfe:dcba:9876::1/64', $fake6).Replace('fdfe:dcba:9876::1/126', ($fake6 -replace '/64$', '/126'))
    $pools = @((Read-Prefix $fake4), (Read-Prefix $fake6))

    $proxyLines = @('  - name: 校园网', '    type: direct', ('    interface-name: ' + $campusAlias))
    if (-not $campV6) { $proxyLines += '    ip-version: ipv4' }
    if (-not $campV4) { $proxyLines += '    ip-version: ipv6' }
    $proxyLines += @('  - name: CTExcel热点', '    type: direct', ('    interface-name: ' + $roamAlias))
    if (-not $roamV6) { $proxyLines += '    ip-version: ipv4' }
    if (-not $roamV4) { $proxyLines += '    ip-version: ipv6' }
    $proxyLines += @('  - name: 校园网内网', '    type: direct', ('    interface-name: ' + $campusAlias),
        '  - name: CTExcel热点本地', '    type: direct', ('    interface-name: ' + $roamAlias))
    $base = @('127.0.0.0/8', '169.254.0.0/16', '224.0.0.0/4', '255.255.255.255/32', '::1/128', 'fe80::/10', 'ff00::/8')
    # Do not let a third adapter or an on-link public prefix bypass TUN.
    # Other physical subnets are only used above to avoid fake-IP collisions.
    $selected = @(@($campRanges + $roamRanges) | Sort-Object -Property Cidr -Unique)
    $lan = @(Get-PrefixList @('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16','100.64.0.0/10','fc00::/7'))
    $private = @(foreach ($range in $selected) {
        foreach ($pool in $lan) {
            if ($range.Bits -ge $pool.Bits -and (Test-PrefixOverlap $range $pool)) { $range.Cidr; break }
        }
    })
    $exclude = @($base + $private | Select-Object -Unique)
    $entries = @($exclude | ForEach-Object { '    - ' + $_ })
    $body = Replace-Section $body '^# @exclude@$' ($entries -join [char]10)

    $skip = @()
    if (($campV4 -xor $campV6) -or ($roamV4 -xor $roamV6)) {
        foreach ($protocol in @('TLS', 'QUIC')) {
            $header = '    ' + $protocol + ':'
            $body = Replace-Section $body ('^' + $header + '$') ($header + [char]10 + '      override-destination: true')
        }
        # Keep the original destination on early IP exceptions. Otherwise
        # overriding a sniffed SNI can silently bypass the IP/family guard.
        $skip = @('  skip-dst-address:', "    - 'rule-set:campus-private-ip'") + $entries
        $boundary = $Template.IndexOf('rule-providers:', [StringComparison]::Ordinal)
        if ($boundary -gt 0) {
            $header = $Template.Substring(0,$boundary)
            foreach ($group in 'dns-cn-v4','dns-cn-v6','dns-roaming-v4','dns-roaming-v6','pfwechat-v4','pfwechat-v6','pfeducationbistu-v4','pfeducationbistu-v6','education-direct-v4','education-direct-v6') {
                if ($header.Contains("  - RULE-SET,$group,")) { $skip += "    - 'rule-set:$group'" }
            }
        }
        foreach ($range in $selected) {
            if ($range.Cidr -notin $exclude) { $skip += '    - ' + $range.Cidr }
        }
    }
    $body = Replace-Section $body '^# @skip@$' ($skip -join [char]10)

    $configured = @($campus.dns | Where-Object { $_ })
    $resolvers = @(foreach ($server in $configured) { New-DnsInfo $server $campus $pools })
    $internal = @($resolvers | Where-Object { $_.Private })
    if (-not $internal.Count) { $internal = $resolvers }
    if (-not $internal.Count -and $configured.Count) { throw '有线接口只提供了回环、虚拟或无效 DNS。请先在有线接口配置可用的校园 DNS。' }
    if (-not $internal.Count) {
        $gateways = @($campus.ipv4Gateways) + @($campus.ipv6Gateways)
        $internal = @(foreach ($gw in $gateways) {
            if (-not $gw) { continue }
            $candidate = New-DnsInfo $gw $campus $pools
            if (-not $candidate) { continue }
            $literal = (Find-IP $gw).ToString().Split('%')[0]
            $hostRoute = Read-Prefix ($literal + $(if ($candidate.IPv6) { '/128' } else { '/32' }))
            if (@($campRanges | Where-Object { Test-PrefixOverlap $_ $hostRoute }).Count -or ($candidate.IPv6 -and (Find-IP $gw).IsIPv6LinkLocal)) { $candidate }
        })
        if ($internal.Count) {
            Write-Warning '有线接口未提供 DNS。暂把已连接的有线网关用作校内域名 DNS，其解析能力尚未验证；如果校内名称无法访问，请配置学校提供的 DNS 后重新生成。'
        }
    }
    if (-not $internal.Count) { throw '有线接口没有可用的 DNS 或网关。' }
    $campusInternal = @($internal | ForEach-Object { $_.Endpoint + '#校园网内网' } | Select-Object -Unique)
    $campusPublic = if ($campV4) { @('https://223.5.5.5/dns-query#校园网', '119.29.29.29#校园网') } else { @('udp://[2400:3200::1]:53#校园网','udp://[2402:4e00::]:53#校园网') }
    $roamingPublic = if ($roamV4) { @('https://1.1.1.1/dns-query#CTExcel热点','https://8.8.8.8/dns-query#CTExcel热点') } else {
        @('https://[2606:4700:4700::1111]/dns-query#CTExcel热点','https://[2001:4860:4860::8888]/dns-query#CTExcel热点')
    }
    $dnsText = ($roamingPublic | ForEach-Object { '    - ' + (Quote-Yaml $_) }) -join [char]10
    $body = Replace-Section $body '^# @bootstrap@$' $dnsText
    if (-not $campV6) { $campusPublic = @($campusPublic | ForEach-Object { $_ + '&disable-ipv6=true' }) }
    if (-not $campV4) { $campusPublic = @($campusPublic | ForEach-Object { $_ + '&disable-ipv4=true' }) }
    if (-not $roamV6) { $roamingPublic = @($roamingPublic | ForEach-Object { $_ + '&disable-ipv6=true' }) }
    if (-not $roamV4) { $roamingPublic = @($roamingPublic | ForEach-Object { $_ + '&disable-ipv4=true' }) }
    $upstreams = @{ campus_internal=$campusInternal; campus_public=$campusPublic; roaming=$roamingPublic }
    foreach ($anchor in $upstreams.Keys) {
        $dnsText = ($upstreams[$anchor] | ForEach-Object { '      - ' + (Quote-Yaml $_) }) -join [char]10
        $body = Replace-Section $body ('^# @' + $anchor + '@$') $dnsText
    }

    $campCidrs = @($campRanges | ForEach-Object { $_.Cidr })
    $roamCidrs = @($roamRanges | ForEach-Object { $_.Cidr })
    $localAddresses = @('  - IP-CIDR,127.0.0.0/8,DIRECT','  - IP-CIDR6,::1/128,DIRECT')
    foreach ($range in @($selected | Sort-Object -Property Bits -Descending)) {
        $policy = if ($campCidrs -contains $range.Cidr) { '校园网内网' } elseif ($roamCidrs -contains $range.Cidr) { 'CTExcel热点本地' } else { 'DIRECT' }
        $type = if ($range.Bytes.Length -eq 16) { 'IP-CIDR6' } else { 'IP-CIDR' }
        $localAddresses += '  - ' + $type + ',' + $range.Cidr + ',' + $policy
    }
    $localRules = @('  - DOMAIN-SUFFIX,localhost,DIRECT') + @($localAddresses | ForEach-Object { $_ + ',no-resolve' })
    $body = Replace-Section $body '^# @local@$' ($localRules -join [char]10)
    $unsupported = @()
    foreach ($version in 4,6) {
        $campOk = if ($version -eq 4) { $campV4 } else { $campV6 }
        $roamOk = if ($version -eq 4) { $roamV4 } else { $roamV6 }
        $family = if ($version -eq 4) { 'IP-CIDR,0.0.0.0/0' } else { 'IP-CIDR6,::/0' }
        foreach ($path in @('校园网','CTExcel热点')) {
            if (($path -eq '校园网' -and $campOk) -or ($path -eq 'CTExcel热点' -and $roamOk)) { continue }
            $mixed = '(?m)^  - RULE-SET,((?:geo-|ext-|reserve-)[a-z0-9_-]+)(?<!-v[46]),' + $path + ',no-resolve$'
            $body = [regex]::Replace($body, $mixed, ('  - AND,((RULE-SET,$1,no-resolve),(' + $family + ',no-resolve)),REJECT' + [char]10 + '$0'))
        }
        $pattern = '(?m)^(  - RULE-SET,[a-z0-9_-]+-v' + $version + ',)'
        if (-not $campOk) { $body = [regex]::Replace($body, $pattern + '校园网(,no-resolve)$', '$1REJECT$2') }
        if (-not $roamOk) {
            $body = [regex]::Replace($body, $pattern + 'CTExcel热点(,no-resolve)$', '$1REJECT$2')
            if ($version -eq 4) { $unsupported += '  - IP-CIDR,0.0.0.0/0,REJECT,no-resolve' }
            else { $unsupported += '  - IP-CIDR6,::/0,REJECT,no-resolve' }
        }
    }
    foreach ($block in $unsupported) {
        $address = $block.Substring(4).Replace(',REJECT,no-resolve', ',no-resolve')
        $body = [regex]::Replace($body, '(?m)^  - DST-PORT,([0-9]+),CTExcel热点$', ('  - AND,((DST-PORT,$1),(' + $address + ')),REJECT' + [char]10 + '$0'))
    }
    # Keep DNS lookups below all domain rules and literal-only family guards.
    # A name resolving to the hotspot subnet must beat the campus private range.
    $body = Replace-Section $body '^# @unsupported@$' (($unsupported + $localAddresses) -join [char]10)
    $body = Replace-Section $body '^# @interfaces@$' ($proxyLines -join [char]10)
    if ($body -match '(?m)^# @[\w-]+@') { throw '发现未替换的模板标记，请升级生成器。' }
    return $body.Replace("`n",$lineEnd) + $Template.Substring($providerStart)
}

if ($MyInvocation.InvocationName -eq '.') { return }
try {
    . (Join-Path $PSScriptRoot 'Snapshot.ps1')
    . (Join-Path $PSScriptRoot 'Choices.ps1')
    if ($FindRule) {
        $data = Get-CTExcelSnapshot -Root $PSScriptRoot
        Show-CTExcelRules -Options $data.Metadata.selection.options -FindRule $FindRule
        return
    }
    if ($UpdateRules) {
        $snapshot = Get-CTExcelSnapshot -Root $PSScriptRoot -Refresh
        Write-Host ("可用规则包  {0}" -f $snapshot.Metadata.release)
        Write-Host '请在两条链路连通后运行 Generate.cmd，重新导入生成的 YAML。'
        return
    }
    $options = @{}
    if ($CampusInterfaceAlias) { $options['CampusInterfaceAlias'] = $CampusInterfaceAlias }
    if ($RoamingInterfaceAlias) { $options['RoamingInterfaceAlias'] = $RoamingInterfaceAlias }
    $facts = Get-PortableNetworkFacts @options
    foreach ($link in $facts.campus,$facts.roaming) {
        $family = @()
        if ($link.hasIPv4InternetRoute) { $family += 'IPv4' }
        if ($link.hasIPv6InternetRoute) { $family += 'IPv6' }
        $label = if ($link.index -eq $facts.campus.index) { '校园网' } else { 'CTExcel热点' }
        Write-Host ("{0}  {1}  {2}  DNS 数量 {3}" -f $label,$link.alias,($family -join ' + '),$link.dns.Count)
    }
    if (-not $CampusInterfaceAlias -or -not $RoamingInterfaceAlias) {
        Write-Host '自动识别按有线校园网、无线手机热点分配。使用校园 Wi-Fi 或 USB 共享时，请显式指定两张网卡的角色。'
    }
    if (-not $facts.campus.hasIPv6InternetRoute -or -not $facts.roaming.hasIPv6InternetRoute) {
        Write-Warning '存在没有 IPv6 默认路由的网卡。地址族或网络改变后，请重新检查两条链路、生成并重新加载配置。'
    }
    if ($CheckLinks) {
        Write-Host '已识别两张独立网卡及默认路由。请确认两条线路的用途和资费。未发起联网或计费测试。'
        return
    }
    $snapshot = Get-CTExcelSnapshot -Root $PSScriptRoot
    $choicesFile = Join-Path $PSScriptRoot 'Choices.txt'
    if (-not $PSBoundParameters.ContainsKey('Rules') -and [IO.File]::Exists($choicesFile)) {
        if ((Get-Item -LiteralPath $choicesFile).Length -gt 512KB) { throw 'Choices.txt 超过允许的大小。' }
        $Rules = [IO.File]::ReadAllText($choicesFile, [Text.UTF8Encoding]::new($false, $true))
    }
    $template = Select-CTExcelProfile -Template $snapshot.Template -Selection $snapshot.Metadata.selection -Rules $Rules -ActiveOnly:$ActiveOnly
    $upstreamTag = $snapshot.Metadata.upstream.tag
    $snapshot = $null
    $generated = ConvertTo-PortableProfile -Template $template -Facts $facts
    $template = $null
    if ($generated -isnot [string] -or $generated.Length -lt 1000000) {
        throw '生成结果不完整。'
    }

    if (!$OutputPath) { $OutputPath = Join-Path $PSScriptRoot ("Dual-Uplink-{0}.yaml" -f $env:COMPUTERNAME) }
    $targetPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
    if ([IO.Path]::GetExtension($targetPath) -notin @('.yaml','.yml')) { throw '输出文件需要使用 .yaml 或 .yml 扩展名。' }
    $folder = [IO.Path]::GetDirectoryName($targetPath)
    if (![IO.Directory]::Exists($folder)) { throw "输出目录不存在 $folder" }
    $first = $null
    $marker = '# CTExcel Windows portable profile'
    if ([IO.File]::Exists($targetPath)) {
        if ([IO.File]::GetAttributes($targetPath) -band [IO.FileAttributes]::ReparsePoint) { throw '不覆盖符号链接。' }
        $oldHash = (Get-FileHash -LiteralPath $targetPath -Algorithm SHA256).Hash
        $reader = [IO.File]::OpenText($targetPath)
        try { $first = $reader.ReadLine() } finally { $reader.Dispose() }
        if ($first -cne $marker) { throw "目标已有其他配置文件。请指定新的 -OutputPath。 $targetPath" }
    }

    $stagePath = Join-Path $folder ('.Dual-Uplink-' + [guid]::NewGuid().ToString('N') + '.yaml')
    try {
        $utf8 = New-Object System.Text.UTF8Encoding($false)
        [IO.File]::WriteAllText($stagePath, ($marker + [Environment]::NewLine + $generated), $utf8)
        $generated = $null
        [GC]::Collect()
        $programDirs = @($env:ProgramFiles, [Environment]::GetEnvironmentVariable('ProgramFiles(x86)'), $env:LOCALAPPDATA) | Where-Object { $_ }
        $corePath = $null
        foreach ($dir in $programDirs) {
            foreach ($relative in @('Clash Verge\verge-mihomo.exe','Programs\Clash Verge\verge-mihomo.exe')) {
                $candidate = Join-Path $dir $relative
                if ([IO.File]::Exists($candidate)) { $corePath = $candidate; break }
            }
            if ($corePath) { break }
        }
        if ($corePath) {
            $scratch = Join-Path ([IO.Path]::GetTempPath()) ('dual-uplink-check-' + [guid]::NewGuid().ToString('N'))
            [void][IO.Directory]::CreateDirectory($scratch)
            try {
                $stageHash = (Get-FileHash -LiteralPath $stagePath -Algorithm SHA256).Hash
                $checkLog = & $corePath -t -d $scratch -f $stagePath 2>&1
                if ($LASTEXITCODE -ne 0 -or $checkLog -match 'parse classical rule|skip invalid domain from rule provider') { throw '本机 Mihomo 内核未通过配置检查，请检查 Clash Verge 版本和网络接口。' }
            } finally {
                if ([IO.Directory]::Exists($scratch) -and -not ([IO.File]::GetAttributes($scratch) -band [IO.FileAttributes]::ReparsePoint)) {
                    foreach ($item in [IO.Directory]::GetFiles($scratch)) {
                        if (-not ([IO.File]::GetAttributes($item) -band [IO.FileAttributes]::ReparsePoint)) { [IO.File]::Delete($item) }
                    }
                    if ([IO.Directory]::GetFileSystemEntries($scratch).Length -eq 0) { [IO.Directory]::Delete($scratch) }
                }
            }
        }
        if (($corePath -and (Get-FileHash -LiteralPath $stagePath -Algorithm SHA256).Hash -cne $stageHash) -or
            ([IO.File]::GetAttributes($stagePath) -band [IO.FileAttributes]::ReparsePoint)) {
            throw '检查期间候选文件发生变化，已取消写入。'
        }
        if ($first -ceq $marker) {
            if (([IO.File]::GetAttributes($targetPath) -band [IO.FileAttributes]::ReparsePoint) -or
                (Get-FileHash -LiteralPath $targetPath -Algorithm SHA256).Hash -cne $oldHash) {
                throw '检查期间原配置发生变化，已保留当前文件。'
            }
            [IO.File]::Replace($stagePath, $targetPath, [NullString]::Value)
        } else {
            [IO.File]::Move($stagePath, $targetPath)
        }
    } finally {
        if ([IO.File]::Exists($stagePath)) { [IO.File]::Delete($stagePath) }
    }
    Write-Host ("规则来自  {0}" -f $upstreamTag)
    Write-Host ("已生成  {0}" -f $targetPath)
    Write-Host '未知域名默认用热点 DNS 解析，最终未命中的连接走 CTExcel 热点。大文件下载前请在连接页确认实际出口。'
    if ($corePath) { Write-Host '本机 Mihomo 内核检查通过。' } else { Write-Warning '未找到 Clash Verge 内核，只生成了 YAML，请在客户端检查后再启用。' }
    Write-Host '在 Clash Verge 的订阅页导入此 YAML，选择规则模式，开启 TUN 和 IPv6，关闭 DNS 覆写。'
    Write-Host '启用配置后，如果 GitHub 头像或图片缺失，运行 Refresh-DNS.cmd，然后按 Ctrl+F5 刷新网页。'
} catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
}
