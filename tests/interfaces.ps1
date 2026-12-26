# Windows PowerShell 5.1 or pwsh. No real interfaces, registry, network or output files.
$ErrorActionPreference = 'Stop'
$path = Join-Path (Split-Path -Parent $PSScriptRoot) 'Generate.ps1'
$errors = $null
$tree = [Management.Automation.Language.Parser]::ParseFile($path, [ref]$null, [ref]$errors)
if ($errors) { throw ($errors.Message -join ', ') }
$names = 'Get-PortableCidr','Select-PortableUplinks','Get-PortableNetworkFacts'
$functions = @($tree.EndBlock.Statements | Where-Object {
    $_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -in $names
})
if ($functions.Count -ne 3) { throw 'Expected three network functions.' }

# Redirect only the OS calls in the extracted functions. Stop if a call site changed.
$stubs = @{
    'Get-ChildItem -LiteralPath $key' = 'Get-FixtureDrivers'
    'Get-ItemProperty -LiteralPath $entry.PSPath' = 'Get-FixtureDriver $entry.PSPath'
    'Get-NetAdapter -IncludeHidden' = 'Get-FixtureHardware'
    'Get-NetRoute -AddressFamily' = 'Get-FixtureRoutes -AddressFamily'
    '& "$env:SystemRoot\System32\netsh.exe" interface "ipv$family" show route store=active' = 'Get-FixtureTable $family'
    '$LASTEXITCODE' = '$script:fixtureExit'
    '[System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()' = '$script:fixtureNics'
}
foreach ($fn in $functions) {
    $source = $fn.Extent.Text
    if ($fn.Name -eq 'Get-PortableNetworkFacts') {
        foreach ($token in $stubs.Keys) {
            if (-not $source.Contains($token)) { throw "Update interface fixture for $token" }
            $source = $source.Replace($token, $stubs[$token])
        }
    }
    . ([scriptblock]::Create($source))
}

function Get-FixtureDrivers {
    foreach ($id in $script:driversById.Keys) { [pscustomobject]@{ PSChildName='0001'; PSPath=$id } }
}
function Get-FixtureDriver($Id) { $script:driversById[$Id] }
function Get-FixtureHardware { $script:fixtureAdapters }
function Get-FixtureRoutes($AddressFamily, $PolicyStore) {
    if ($PolicyStore -ne 'ActiveStore') { throw 'Wrong route store' }
    if ($script:cimUnavailable -contains $AddressFamily) { throw 'CIM unavailable' }
    $script:routesByFamily[$AddressFamily]
}
function Get-FixtureTable($Family) {
    $script:netshCalls += $Family
    $script:linesByFamily[$Family]
}
function New-FixtureAddress($Literal, $Length, $State='Preferred') {
    [pscustomobject]@{ Address=[Net.IPAddress]$Literal; PrefixLength=$Length; DuplicateAddressDetectionState=$State }
}
function New-FixtureNic($Name, $Type, $Index, $Unicast, $V6Index=$Index) {
    $props = [pscustomobject]@{
        I4=[uint32]$Index; I6=[uint32]$V6Index; UnicastAddresses=@($Unicast); DnsAddresses=@()
        GatewayAddresses=@([pscustomobject]@{ Address=[Net.IPAddress]'192.0.2.254' })
    }
    $props | Add-Member ScriptMethod GetIPv4Properties { [pscustomobject]@{ Index=$this.I4 } }
    $props | Add-Member ScriptMethod GetIPv6Properties { [pscustomobject]@{ Index=$this.I6 } }
    $nic = [pscustomobject]@{
        Id=$Name; Name=$Name; Description='Test NIC'; NetworkInterfaceType=$Type
        OperationalStatus='Up'; Properties=$props
    }
    $nic | Add-Member ScriptMethod GetIPProperties { $this.Properties }
    $nic
}
function New-FixtureRoute($Index, $NextHop, $Prefix='0.0.0.0/0', $State='Alive') {
    [pscustomobject]@{ InterfaceIndex=$Index; NextHop=$NextHop; DestinationPrefix=$Prefix; State=$State }
}
function Assert-Case($Condition, $Message) {
    if (-not $Condition) { throw $Message }
    $script:checks++
}
function Assert-Failure([scriptblock]$Action, $Pattern) {
    $errorText = ''
    try { $null = & $Action } catch { $errorText = $_.Exception.Message }
    Assert-Case ($errorText -match $Pattern) "Expected failure matching $Pattern. Actual: $errorText"
}

$checks = 0
Assert-Case ((Get-PortableCidr '192.0.2.193' 25) -eq '192.0.2.128/25') 'IPv4 mask'
Assert-Case ((Get-PortableCidr '2001:db8:1:ffff::1' 57) -eq '2001:db8:1:ff80::/57') 'IPv6 mask'
Assert-Case ((Get-PortableCidr 'fe80::7%24' 128) -eq 'fe80::7/128') 'Scope in subnet'
Assert-Case (-not (Get-PortableCidr '192.0.2.1' 0)) 'Zero prefix'
Assert-Case (-not (Get-PortableCidr '192.0.2.1' 33)) 'Too many bits'
Assert-Case (-not (Get-PortableCidr $null 24)) 'Missing IP'

$lan = New-FixtureNic 'Wired' 6 11 @((New-FixtureAddress '192.0.2.5' 24),(New-FixtureAddress '192.0.2.6' 32))
$hot = New-FixtureNic 'Hotspot' 71 22 (New-FixtureAddress '198.51.100.5' 24) 23
$other = New-FixtureNic 'USB' 6 33 (New-FixtureAddress '203.0.113.5' 24)
$fixtureNics = $lan,$hot
$fixtureAdapters = @([pscustomobject]@{ ifIndex=11; HardwareInterface=$true; Virtual=$false })
$driversById = @{
    Hotspot=[pscustomobject]@{ NetCfgInstanceId='Hotspot'; Characteristics=4 }
    USB=[pscustomobject]@{ NetCfgInstanceId='USB'; Characteristics=4 }
}
$cimUnavailable = @()
$fixtureExit = 0
$netshCalls = @()
$linesByFamily = @{4=@(); 6=@()}
$lanRoute = New-FixtureRoute 11 '192.0.2.1'
$hotRoute = New-FixtureRoute 22 '198.51.100.1'
$routesByFamily = @{ IPv4=@($lanRoute, $lanRoute, $hotRoute); IPv6=@() }
$facts = Get-PortableNetworkFacts
Assert-Case ($facts.campus.alias -eq 'Wired' -and $facts.roaming.alias -eq 'Hotspot') 'Auto selection'
Assert-Case ($facts.campus.ipv4Gateways.Count -eq 1 -and $facts.campus.gateway -eq '192.0.2.1') 'Active, unique gateway'
Assert-Case ($facts.localSubnets.Count -eq 2 -and $facts.localSubnets -contains '192.0.2.0/24') 'Subnet reduction'
Assert-Case (-not $netshCalls.Count) 'Do not override a successful CIM read'
Assert-Failure { Get-PortableNetworkFacts Wired Wired } '不同'
Assert-Failure { Get-PortableNetworkFacts 'Wi*' Hotspot } '不可用'
Assert-Failure { Select-PortableUplinks -Interfaces @() } '-CampusInterfaceAlias'
$fixtureNics = @($lan)
Assert-Failure { Get-PortableNetworkFacts } '-RoamingInterfaceAlias'
$gone = New-FixtureNic 'Disconnected' 6 44 (New-FixtureAddress '203.0.113.12' 24)
$gone | Add-Member -Force ScriptMethod GetIPProperties { throw 'Adapter removed' }
$fixtureNics = $lan,$gone,$hot
Assert-Case ((Get-PortableNetworkFacts).interfaces.Count -eq 2) 'Disconnected during enumeration'
$fixtureNics = @($lan,$hot,$other)
$routesByFamily.IPv4 += New-FixtureRoute 33 '203.0.113.1'
Assert-Failure { Get-PortableNetworkFacts } '-CampusInterfaceAlias'
Assert-Case ((Get-PortableNetworkFacts USB).campus.index -eq 33) 'Explicit selection'
$other.Description = 'Hyper-V Virtual Ethernet Adapter'
Assert-Case ((Get-PortableNetworkFacts).localSubnets.Count -eq 2) 'Virtual subnet leaked'
Assert-Failure { Get-PortableNetworkFacts USB } '不可用'
$other.Description = 'Test NIC'
$driversById.USB.Characteristics = 5
Assert-Case ((Get-PortableNetworkFacts).interfaces.Count -eq 2) 'NDIS virtual flag'
$driversById.Remove('USB')
Assert-Case ((Get-PortableNetworkFacts).campus.alias -eq 'Wired') 'Do not auto-select unidentified hardware'
Assert-Case ((Get-PortableNetworkFacts USB).campus.index -eq 33) 'Explicit choice without driver metadata'

$fixtureNics = $lan,$hot
foreach ($bad in '0.0.0.0','::','198.51.100.5','169.254.4.2','127.0.0.1','224.0.0.1','fe80::1','Hotspot','1234567890') {
    $routesByFamily.IPv4 = $lanRoute,(New-FixtureRoute 22 $bad)
    Assert-Failure { Get-PortableNetworkFacts } '-RoamingInterfaceAlias'
}
foreach ($route in @((New-FixtureRoute 22 '198.51.100.1' '0.0.0.0/1'),
                     (New-FixtureRoute 22 '198.51.100.1' '0.0.0.0/0' Dead),
                     (New-FixtureRoute 0 '198.51.100.1'))) {
    $routesByFamily.IPv4 = $lanRoute,$route
    Assert-Failure { Get-PortableNetworkFacts } '-RoamingInterfaceAlias'
}
$routesByFamily.IPv4 = @($lanRoute)
Assert-Failure { Get-PortableNetworkFacts } '-RoamingInterfaceAlias'
$hot.Properties.UnicastAddresses = @((New-FixtureAddress '2001:db9:1::5' 64),
    (New-FixtureAddress 'fe80::5%23' 64),
    (New-FixtureAddress '198.51.100.5' 0),(New-FixtureAddress '198.51.100.6' 24 Tentative))
$hot.Properties.DnsAddresses = [Net.IPAddress]'fe80::2',[Net.IPAddress]'fe80::3%11'
$routesByFamily.IPv4 = $lanRoute,$hotRoute
$routesByFamily.IPv6 = @((New-FixtureRoute 23 'fe80::1' '::/0'),(New-FixtureRoute 23 'fe80::1%23' '::/0'))
$facts = Get-PortableNetworkFacts
Assert-Case ($facts.roaming.hasIPv6InternetRoute -and -not $facts.roaming.hasIPv4InternetRoute) 'IPv6 only'
Assert-Case ($facts.roaming.ipv6Gateways.Count -eq 1 -and $facts.roaming.ipv6Gateways[0] -eq 'fe80::1%23') 'Gateway zone'
Assert-Case ($facts.roaming.dns6.Count -eq 1 -and $facts.roaming.dns6[0] -eq 'fe80::2%23') 'DNS zone'
$hot.Properties.I4 = 0
Assert-Case ((Get-PortableNetworkFacts).roaming.index -eq 23) 'IPv6-only adapter index'
$hot.Properties.I4 = 22
foreach ($bad in 'fe80::1%11','fe80::5','::','::%23','::1','::ffff:192.0.2.2','ff02::1','10.1.2.3','2001:db9:1::5') {
    $routesByFamily.IPv6 = @(New-FixtureRoute 23 $bad '::/0')
    Assert-Failure { Get-PortableNetworkFacts } '-RoamingInterfaceAlias'
}
$cimUnavailable = @('IPv6')
$linesByFamily[6] = @('本地化 标题','否  手动  256   ::/0   23   fe80::1')
Assert-Case ((Get-PortableNetworkFacts).roaming.ipv6Gateways[0] -eq 'fe80::1%23') 'IPv6 fallback'
Assert-Case (($netshCalls -join ',') -eq '6') 'One failed address family'
foreach ($bad in 'fe80::12','fd00::5','2001:db8::5') {
    $hot.Properties.UnicastAddresses = @(New-FixtureAddress $bad 64)
    Assert-Failure { Get-PortableNetworkFacts } '-RoamingInterfaceAlias'
}
$cimUnavailable = @('IPv4','IPv6')
$hot.Properties.UnicastAddresses = @(New-FixtureAddress '198.51.100.5' 24)
$linesByFamily[4] = @('No Manual 0 0.0.0.0/0 11 192.0.2.1','No Manual 0 0.0.0.0/0 22 Hotspot')
Assert-Failure { Get-PortableNetworkFacts } '-RoamingInterfaceAlias'
$linesByFamily[4] += 'No Manual 0 0.0.0.0/0 22 198.51.100.1'
Assert-Case ((Get-PortableNetworkFacts).roaming.gateway -eq '198.51.100.1') 'IPv4 fallback'
$hot.Properties.UnicastAddresses += New-FixtureAddress '2001:db9:1::5' 64
$facts = Get-PortableNetworkFacts
Assert-Case ($facts.roaming.hasIPv4InternetRoute -and $facts.roaming.hasIPv6InternetRoute) 'Dual-stack hotspot'
$fixtureExit = 1
Assert-Failure { Get-PortableNetworkFacts -WarningAction SilentlyContinue } '-CampusInterfaceAlias'
Write-Output "interfaces: $checks checks passed (PowerShell $($PSVersionTable.PSVersion))"
