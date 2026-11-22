[CmdletBinding()]
param(
    [string]$CampusInterfaceAlias,
    [string]$RoamingInterfaceAlias,
    [string]$OutputPath
)

$ErrorActionPreference = 'Stop'

function Get-PortableCidr {
    param([System.Net.IPAddress]$Address, [int]$Length)
    $bytes = $Address.GetAddressBytes()
    if ($Length -le 0 -or $Length -gt 8 * $bytes.Length) { return }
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
    $ready = @($Interfaces | Where-Object { $_.hasIPv4InternetRoute -or $_.hasIPv6InternetRoute })
    $found = @{}
    $descriptions = @($Interfaces | ForEach-Object { '{0} (#{1}, {2})' -f $_.alias, $_.index, $_.type }) -join ', '
    foreach ($role in 'campus','roaming') {
        $requested = if ($role -eq 'campus') { $CampusInterfaceAlias } else { $RoamingInterfaceAlias }
        if (-not $requested) { continue }
        $match = @($ready | Where-Object { $_.alias -eq $requested -and ($_.isPhysical -or $_.canSelectManually) })
        if ($match.Count -ne 1) {
            throw "Interface '$requested' for $role is unavailable, virtual, or lacks a usable default route. Connected interfaces: $descriptions"
        }
        $found[$role] = $match[0]
    }
    if ($found.Count -eq 2 -and $found.campus.index -eq $found.roaming.index) {
        throw 'Campus and roaming must use different physical interfaces.'
    }
    foreach ($role in 'campus','roaming') {
        if ($found.ContainsKey($role)) { continue }
        $type = if ($role -eq 'campus') { 'ethernet' } else { 'wifi' }
        $used = @($found.Values | ForEach-Object { $_.index })
        $eligible = @($ready | Where-Object { $_.isPhysical -and $_.type -eq $type -and $used -notcontains $_.index })
        if ($eligible.Count -ne 1) {
            $flag = if ($role -eq 'campus') { '-CampusInterfaceAlias' } else { '-RoamingInterfaceAlias' }
            throw "Found $($eligible.Count) eligible $type interfaces for $role. Connect both uplinks or specify $flag using the exact adapter name. Connected interfaces: $descriptions"
        }
        $found[$role] = $eligible[0]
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

    $routes = @{ 4=@{}; 6=@{} }
    $tableRead = @{}
    foreach ($family in 4,6) {
        try {
            $lines = @(& "$env:SystemRoot\System32\netsh.exe" interface "ipv$family" show route store=active 2>$null)
            $tableRead[$family] = $false
            if ($LASTEXITCODE -eq 0) {
                foreach ($line in $lines) {
                    # Prefix and index are machine data even when Windows localizes the column headings.
                    if ($line -notmatch '(?:^|\s)(?<prefix>[0-9a-fA-F:.]+/[0-9]+)\s+(?<idx>[0-9]+)\s+(?<via>.+?)\s*$') { continue }
                    $tableRead[$family] = $true
                    if ($Matches.prefix -notin '::/0','0.0.0.0/0') { continue }
                    $idx = [int]$Matches.idx
                    $next = $null
                    $via = $Matches.via.Trim()
                    $hops = @()
                    if ([System.Net.IPAddress]::TryParse($via, [ref]$next)) {
                        if ($next.IsIPv6LinkLocal -and $next.ScopeId -eq 0) { $next.ScopeId = $idx }
                        $hops = @($next.IPAddressToString)
                    }
                    $routes[$family][$idx] = @($routes[$family][$idx] | Where-Object { $_ }) + $hops
                }
            }
        } catch { $tableRead[$family] = $false }
        if (-not $tableRead[$family]) {
            try {
                $target = if ($family -eq 4) { '0.0.0.0/0' } else { '::/0' }
                $active = @(Get-NetRoute -AddressFamily "IPv$family" -PolicyStore ActiveStore -ErrorAction Stop)
                foreach ($r in $active | Where-Object DestinationPrefix -eq $target) {
                    $idx = [int]$r.InterfaceIndex
                    $hop = [System.Net.IPAddress]::Parse($r.NextHop)
                    if ($hop.IsIPv6LinkLocal -and $hop.ScopeId -eq 0) { $hop.ScopeId = $idx }
                    $routes[$family][$idx] = @($routes[$family][$idx] | Where-Object { $_ }) + $hop.IPAddressToString
                }
                $tableRead[$family] = $true
            } catch { }
        }
    }
    $facts = @(foreach ($nic in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
        $ifType = [int]$nic.NetworkInterfaceType
        if ($nic.OperationalStatus -ne 'Up' -or $ifType -notin 6,26,62,69,71,117,243,244) { continue }
        $props = $nic.GetIPProperties()
        $index4 = $null
        $index6 = $null
        try { $index4 = $props.GetIPv4Properties().Index } catch { }
        try { $index6 = $props.GetIPv6Properties().Index } catch { }
        $index = if ($index4 -gt 0) { $index4 } else { $index6 }
        if ($index -le 0) { continue }

        $driver = $drivers[[string]$nic.Id]
        $adapter = $hardware[[string]$index]
        $flags = 0
        $component = ''
        if ($driver -and $driver.PSObject.Properties['Characteristics']) { $flags = [int]$driver.Characteristics }
        if ($driver -and $driver.PSObject.Properties['ComponentId']) { $component = [string]$driver.ComponentId }
        $virtual = (($flags -band 1) -ne 0) -or ($null -ne $adapter -and $adapter.Virtual)
        $physical = -not $virtual -and ((($flags -band 4) -ne 0) -or
                    ($null -ne $adapter -and $adapter.HardwareInterface) -or
                    ($component -match '^(PCI|USB|PCMCIA|SD)\\'))
        $software = ([string]$nic.Description + ' ' + $component)
        if (-not $physical -and $software -match 'wintun|wireguard|openvpn|tap[- ]windows|tap0901|tailscale|zerotier|sing[- ]?tun|sangfor|vpn|tunnel') { continue }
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
            if ($bytes.Length -eq 4) {
                if ($bytes[0] -eq 0 -or $bytes[0] -ge 224 -or ($bytes[0] -eq 169 -and $bytes[1] -eq 254)) { continue }
                $addresses4 += $addr.IPAddressToString
            } else {
                if ($addr.IsIPv6LinkLocal -or $addr.IsIPv6Multicast -or $addr.Equals([System.Net.IPAddress]::IPv6Any)) { continue }
                if (($bytes[0] -band 224) -eq 32 -and -not ($bytes[0] -eq 32 -and $bytes[1] -eq 1 -and $bytes[2] -eq 13 -and $bytes[3] -eq 184)) {
                    $globals6 += $addr.IPAddressToString
                }
            }
            $length = $uc.PrefixLength
            $cidr = Get-PortableCidr $addr $length
            if ($cidr) { $subnetRows += [pscustomobject]@{ cidr=$cidr; address=$addr; length=$length; bytes=$bytes.Length } }
        }
        if (-not $subnetRows.Count) { continue }
        $networks = @($subnetRows | Where-Object {
            $row=$_
            -not @($subnetRows | Where-Object {
                $_.bytes -eq $row.bytes -and $_.length -lt $row.length -and
                (Get-PortableCidr $row.address $_.length) -eq $_.cidr
            }).Count
        } | ForEach-Object { $_.cidr } | Sort-Object -Unique)

        $gw4 = @($props.GatewayAddresses | ForEach-Object { $_.Address } | Where-Object { $_.AddressFamily -eq 'InterNetwork' } | ForEach-Object { $_.IPAddressToString })
        $gw6 = @($props.GatewayAddresses | ForEach-Object { $_.Address } | Where-Object { $_.AddressFamily -eq 'InterNetworkV6' } | ForEach-Object { $_.IPAddressToString })
        $default4 = $null -ne $index4 -and $routes[4].ContainsKey($index4)
        $default6 = $null -ne $index6 -and $routes[6].ContainsKey($index6)
        if ($default4) { $gw4 = @($routes[4][$index4] | Where-Object { $_ }) }
        if ($default6) { $gw6 = @($routes[6][$index6] | Where-Object { $_ }) }
        # A configured gateway is the last-resort indicator only when the active table could not be read.
        if (-not $tableRead[4]) { $default4 = $gw4.Count -gt 0 }
        if (-not $tableRead[6]) { $default6 = $false }
        $dns4=@()
        $dns6=@()
        foreach ($ns in $props.DnsAddresses) {
            if ($ns.AddressFamily -eq 'InterNetwork') {
                if (-not $ns.Equals([System.Net.IPAddress]::Any)) { $dns4 += $ns.IPAddressToString }
            } elseif ($ns.AddressFamily -eq 'InterNetworkV6' -and -not $ns.Equals([System.Net.IPAddress]::IPv6Any) -and
                      $ns.IPAddressToString -notmatch '^fec0:0:0:ffff::[123](%\d+)?$') {
                if ($ns.IsIPv6LinkLocal -and $ns.ScopeId -eq 0 -and $index6) { $ns.ScopeId = $index6 }
                $dns6 += $ns.IPAddressToString
            }
        }
        $dns4 = @($dns4 | Select-Object -Unique)
        $dns6 = @($dns6 | Select-Object -Unique)
        [pscustomobject]@{
            alias=$nic.Name; index=$index; index6=$index6; type=$type; isPhysical=[bool]$physical
            canSelectManually=[bool]($physical -or (-not $virtual -and -not $driver -and -not $adapter -and $software -notmatch 'virtual|vmnet|hyper-v|vethernet'))
            ipv4Address=($addresses4 | Select-Object -First 1); ipv4Addresses=$addresses4
            gateway=($gw4 | Select-Object -First 1); ipv4Gateways=$gw4; ipv6Gateways=$gw6
            dns=@($dns4 + $dns6); dns4=$dns4; dns6=$dns6; localSubnets=$networks
            hasIPv4InternetRoute=[bool]($default4 -and $addresses4.Count)
            hasIPv6InternetRoute=[bool]($default6 -and $globals6.Count); globalIPv6Addresses=$globals6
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
    $providers = $Template.Substring($providerStart)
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

    $proxyLines = @('proxies:', '  - name: 校园网', '    type: direct', ('    interface-name: ' + $campusAlias),
        '  - name: CTExcel热点', '    type: direct', ('    interface-name: ' + $roamAlias))
    if (-not $roamV6) { $proxyLines += '    ip-version: ipv4' }
    if (-not $roamV4) { $proxyLines += '    ip-version: ipv6' }
    $body = Replace-Section $body '(?ms)^proxies:\n.*?(?=^tun:)' (($proxyLines -join "`n") + "`n`n")
    $base = @('127.0.0.0/8', '169.254.0.0/16', '224.0.0.0/4', '255.255.255.255/32', '::1/128', 'fe80::/10', 'ff00::/8')
    $exclude = @($base + @($local | ForEach-Object { $_.Cidr }) | Select-Object -Unique)
    $entries = @('  route-exclude-address:') + @($exclude | ForEach-Object { '    - ' + $_ })
    $body = Replace-Section $body '(?ms)^  route-exclude-address:\n(?:    - [^\n]+\n)+' (($entries -join "`n") + "`n")

    if ($roamV4 -xor $roamV6) {
        # A browser can supply an address in the family the hotspot cannot use.
        # Use its TLS/QUIC hostname to resolve a reachable address on the selected uplink.
        foreach ($protocol in @('TLS', 'QUIC')) {
            $header = '    ' + $protocol + ':'
            $body = Replace-Section $body ('(?m)^' + $header + '$') ($header + "`n      override-destination: true")
        }
        $skip = @('  skip-dst-address:', "    - 'rule-set:campus-private-ip'") + @($exclude | ForEach-Object { '    - ' + $_ })
        $body = Replace-Section $body '(?m)^  sniff:$' (($skip -join "`n") + "`n  sniff:")
    }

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
    $campusInternal = @($internal | ForEach-Object { $_.Endpoint + '#校园网' } | Select-Object -Unique)
    $campusPublic = if ($campV4) { @('https://223.5.5.5/dns-query#校园网', '119.29.29.29#校园网') } else { @('udp://[2400:3200::1]:53#校园网','udp://[2402:4e00::]:53#校园网') }
    $roamingPublic = if ($roamV4) { @('https://1.1.1.1/dns-query#CTExcel热点','https://8.8.8.8/dns-query#CTExcel热点') } else {
        @('https://[2606:4700:4700::1111]/dns-query#CTExcel热点','https://[2001:4860:4860::8888]/dns-query#CTExcel热点')
    }
    if (-not $roamV6) { $roamingPublic = @($roamingPublic | ForEach-Object { $_ + '&disable-ipv6=true' }) }
    $dnsText = ($roamingPublic | ForEach-Object { '    - ' + (Quote-Yaml $_) }) -join "`n"
    $body = Replace-Section $body '(?m)(?<=^  nameserver: &roaming\n)(?:    - [^\n]+\n)+' ($dnsText + "`n")
    foreach ($anchor in @('campus_internal','campus_public')) {
        $upstreams = if ($anchor -eq 'campus_internal') { $campusInternal } else { $campusPublic }
        $dnsText = (@($upstreams) | ForEach-Object { '      - ' + (Quote-Yaml $_) }) -join "`n"
        $body = Replace-Section $body ("(?m)(?<=&" + $anchor + "\n)(?:      - [^\n]+\n)+") ($dnsText + "`n")
    }
    $body = $body.Replace('解析器以 IPv4 地址建立加密连接，海外查询绑定热点，避免引导解析循环。','公共 DNS 使用字面 IP 连接。每个上游按直连出站绑定到指定网卡。')

    $campCidrs = @($campRanges | ForEach-Object { $_.Cidr })
    $roamCidrs = @($roamRanges | ForEach-Object { $_.Cidr })
    $localRules = @('  - DOMAIN-SUFFIX,localhost,DIRECT','  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve','  - IP-CIDR6,::1/128,DIRECT,no-resolve')
    foreach ($range in @($local | Sort-Object -Property Bits -Descending)) {
        $policy = if ($campCidrs -contains $range.Cidr) { '校园网' } elseif ($roamCidrs -contains $range.Cidr) { 'CTExcel热点' } else { 'DIRECT' }
        $type = if ($range.Bytes.Length -eq 16) { 'IP-CIDR6' } else { 'IP-CIDR' }
        $localRules += '  - ' + $type + ',' + $range.Cidr + ',' + $policy + ',no-resolve'
    }
    $body = Replace-Section $body '(?ms)^  - DOMAIN-SUFFIX,localhost,DIRECT\n.*?(?=^  - RULE-SET,dns-cn-addresses,)' (($localRules -join "`n") + "`n")
    if ($roamV6) {
        $body = $body.Replace('RULE-SET,dns-roaming-v6,REJECT,no-resolve','RULE-SET,dns-roaming-v6,CTExcel热点,no-resolve')
        $body = $body.Replace('IP-CIDR6,::/0,REJECT,no-resolve','IP-CIDR6,::/0,CTExcel热点,no-resolve')
    }
    return $body.Replace("`n",$lineEnd) + $providers
}

try {
    $templatePath = Join-Path $PSScriptRoot 'data\rules.template'
    $actualHash = (Get-FileHash -LiteralPath $templatePath -Algorithm SHA256).Hash
    if ($actualHash -ne 'e9744ff9ad310b8b32a6eb175c00db6fbf5d096983210569b327cee319a9754d') {
        throw '规则模板不完整或版本不匹配，请重新解压同一份压缩包。'
    }
    $options = @{}
    if ($CampusInterfaceAlias) { $options['CampusInterfaceAlias'] = $CampusInterfaceAlias }
    if ($RoamingInterfaceAlias) { $options['RoamingInterfaceAlias'] = $RoamingInterfaceAlias }
    $facts = Get-PortableNetworkFacts @options
    $template = [System.IO.File]::ReadAllText($templatePath, [System.Text.Encoding]::UTF8)
    $generated = ConvertTo-PortableProfile -Template $template -Facts $facts
    if ($generated -isnot [string] -or $generated.Length -lt 1000000) {
        throw '生成结果不完整。'
    }

    if (!$OutputPath) { $OutputPath = Join-Path $PSScriptRoot ("Dual-Uplink-{0}.yaml" -f $env:COMPUTERNAME) }
    $targetPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
    if ([IO.Path]::GetExtension($targetPath) -notin @('.yaml','.yml')) { throw '输出文件需要使用 .yaml 或 .yml 扩展名。' }
    $folder = [IO.Path]::GetDirectoryName($targetPath)
    if (![IO.Directory]::Exists($folder)) { throw "输出目录不存在 $folder" }
    $marker = '# CTExcel Windows portable profile'
    if ([IO.File]::Exists($targetPath)) {
        $reader = [IO.File]::OpenText($targetPath)
        try { $first = $reader.ReadLine() } finally { $reader.Dispose() }
        if ($first -ne $marker) { throw "目标已有其他配置文件。请指定新的 -OutputPath。 $targetPath" }
    }

    $stagePath = Join-Path $folder ('.Dual-Uplink-' + [guid]::NewGuid().ToString('N') + '.yaml')
    try {
        $utf8 = New-Object System.Text.UTF8Encoding($false)
        [IO.File]::WriteAllText($stagePath, ($marker + [Environment]::NewLine + $generated), $utf8)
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
                & $corePath -t -d $scratch -f $stagePath | Out-Null
                if ($LASTEXITCODE -ne 0) { throw '本机 Mihomo 内核未通过配置检查，请检查 Clash Verge 版本和网络接口。' }
            } finally {
                if ([IO.Directory]::Exists($scratch) -and [IO.Directory]::GetFileSystemEntries($scratch).Length -eq 0) {
                    [IO.Directory]::Delete($scratch)
                }
            }
        }
        Move-Item -LiteralPath $stagePath -Destination $targetPath -Force
    } finally {
        if ([IO.File]::Exists($stagePath)) { [IO.File]::Delete($stagePath) }
    }
    Write-Host ("校园网  {0}" -f $facts.campus.alias)
    Write-Host ("手机热点  {0}" -f $facts.roaming.alias)
    Write-Host ("已生成  {0}" -f $targetPath)
    if ($corePath) { Write-Host '本机 Mihomo 内核检查通过。' }
    Write-Host '在 Clash Verge 的订阅页导入此 YAML，选择规则模式，开启 TUN 和 IPv6，关闭 DNS 覆写。'
    Write-Host '启用配置后，如果 GitHub 头像或图片缺失，运行 Refresh-DNS.cmd，然后按 Ctrl+F5 刷新网页。'
} catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
}
