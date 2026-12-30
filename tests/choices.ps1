#requires -Version 5.1
# Validate the exact local bundle without reading a cache or contacting a release server.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Root,
    [Parameter(Mandatory)][string]$CorePath,
    [string]$ScratchRoot = [IO.Path]::GetTempPath()
)
$ErrorActionPreference = 'Stop'
$Root = (Resolve-Path -LiteralPath $Root).Path
$CorePath = (Resolve-Path -LiteralPath $CorePath).Path
. (Join-Path $PSScriptRoot '..\Snapshot.ps1')
. (Join-Path $PSScriptRoot '..\Choices.ps1')

# Import just the converter and synthetic fixtures. Neither script entry point may run here.
foreach ($path in '..\Generate.ps1','profiles.ps1') {
    $tokens = $errors = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot $path), [ref]$tokens, [ref]$errors)
    if ($errors) { throw ($errors -join [Environment]::NewLine) }
    foreach ($fn in $ast.EndBlock.Statements) {
        if ($fn -is [Management.Automation.Language.FunctionDefinitionAst] -and
            $fn.Name -in 'ConvertTo-PortableProfile','New-SplitAdapter','New-SplitFacts','Invoke-SplitCheck') {
            . ([scriptblock]::Create($fn.Extent.Text))
        }
    }
}

function Assert-Choice([bool]$Ok, [string]$Reason) {
    if (-not $Ok) { throw "$caseName - $Reason" }
}

function Get-ChoiceUtc($Value) {
    if ($Value -is [datetime]) { return $Value.ToUniversalTime() }
    return [DateTimeOffset]::Parse([string]$Value, [Globalization.CultureInfo]::InvariantCulture).UtcDateTime
}

function Get-ChoiceHeader([string]$Text) {
    $end = $Text.IndexOf("`nrule-providers:`n", [StringComparison]::Ordinal)
    Assert-Choice ($end -gt 0) 'Missing provider boundary'
    $head = $Text.Substring(0, $end + 1)
    Assert-Choice ($head -notmatch '(?im)^(?:proxy-providers:|external-ui(?:-url)?:|geox-url:| +(?:url|path):| +-[^\r\n]*(?:GEOIP|GEOSITE|IP-ASN),)') 'External dependencies'
    return $head
}

# Store offsets instead of copying every large payload. Read actual routes independently of selection.plan.
function Get-ChoiceProviders([string]$Text, [int]$Offset) {
    $map = @{}
    $keys = [regex]::new('(?m)^  ([^ \r\n:]+):$').Matches($Text, $Offset)
    $external = [regex]::new('(?i)(?:GEOIP|GEOSITE|IP-ASN),')
    for ($i = 0; $i -lt $keys.Count; $i++) {
        $key = $keys[$i].Groups[1].Value
        $start = $keys[$i].Index
        $end = if ($i + 1 -lt $keys.Count) { $keys[$i+1].Index } else { $Text.Length }
        $size = $end - $start
        $info = $Text.Substring($start, [Math]::Min(256, $size))
        Assert-Choice (-not $map.ContainsKey($key) -and $info -cmatch '(?m)^    type: inline$') "Invalid provider $key"
        if ($info -match '(?m)^    behavior: classical$') {
            Assert-Choice (-not $external.IsMatch($Text.Substring($start,$size))) "External geodata $key"
        }
        $map[$key] = [pscustomobject]@{ Start=$start; Size=$size; IP=($info -match '(?m)^    behavior: ipcidr$') }
    }
    return $map
}

function Get-ChoiceRoutes([string]$Head) {
    $rows = @{}
    foreach ($row in [regex]::Matches($Head, '(?m)^  - RULE-SET,([^,\n]+),([^\n]+)$')) {
        $key = $row.Groups[1].Value
        $rows[$key] += $row.Groups[2].Value + '|'
    }
    return $rows
}

function Test-ChoicePayloads([string]$Text, [string]$Head, $Rows) {
    $parts = Get-ChoiceProviders $Text $Head.Length
    Assert-Choice ($parts.Count -eq $Rows.Count -and $parts.Count -lt $original.Count) 'Not exactly the enabled providers'
    $ip = 0
    foreach ($key in $Rows.Keys) {
        $a = $original[$key]
        $b = $parts[$key]
        Assert-Choice ($a -and $b -and $a.Size -eq $b.Size -and
            $template.Substring($a.Start,$a.Size).Equals($Text.Substring($b.Start,$b.Size), [StringComparison]::Ordinal)) "Changed or missing payload $key"
        if ($b.IP) { $ip++ }
    }
    Assert-Choice ($ip -gt 0 -and $ip -lt $Rows.Count) 'Missing IP or domain rules'
    Write-Host ("$caseName - {0} domain/classical, {1} IP, {2} omitted" -f ($parts.Count-$ip), $ip, ($original.Count-$parts.Count))
}

function Test-ChoiceCore([string]$Text, [switch]$Overrides, [switch]$DualStack) {
    $facts = if ($DualStack) { New-SplitFacts } else { New-SplitFacts '6' '4' }
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $profile = ConvertTo-PortableProfile $Text $facts
    if ($Overrides) {
        foreach ($id in 'geoip-jp','geoip-ad') {
            $target = if ($id -eq 'geoip-jp') { 'CTExcel热点' } else { '校园网' }
            $blocked = if ($id -eq 'geoip-jp') { 'IP-CIDR6,::/0' } else { 'IP-CIDR,0.0.0.0/0' }
            foreach ($key in $options[$id].parts) {
                $guard = "  - AND,((RULE-SET,$key,no-resolve),($blocked,no-resolve)),REJECT`n"
                Assert-Choice ($profile.Contains($guard + "  - RULE-SET,$key,$target,no-resolve`n")) "Missing mixed-IP guard $key"
                Assert-Choice ($profile.Contains("  - RULE-SET,$key,$target`n")) "Missing late lookup $key"
            }
        }
        foreach ($key in $options['extra:cn-bgp-agreement'].parts) {
            Assert-Choice ($profile.Contains("  - RULE-SET,$key,REJECT,no-resolve`n") -and
                           $profile.Contains("  - RULE-SET,$key,校园网`n")) "Single-stack lookup $key"
        }
    }
    [IO.File]::WriteAllText($fixture, $profile, [Text.UTF8Encoding]::new($false))
    $profile = $null
    $bytes = (Get-Item -LiteralPath $fixture).Length
    $render = $watch.Elapsed.TotalSeconds
    $watch.Restart()
    Invoke-SplitCheck
    Write-Host ("$caseName - {0:N0} bytes, render {1:F2}s, Mihomo -t {2:F2}s" -f $bytes,$render,$watch.Elapsed.TotalSeconds)
}

function Assert-ChoiceRejected([string]$Rules, [string]$Pattern) {
    try { $null = Select-CTExcelProfile -Template $template -Selection $selection -Rules $Rules -Now $fresh -ActiveOnly }
    catch {
        if ($_.Exception.Message -notmatch $Pattern) { throw }
        return
    }
    throw "Unexpectedly accepted $Rules"
}

function Get-ChoiceVariant([string]$Rules, [datetime]$Now, [int]$Warnings) {
    $result = @(Select-CTExcelProfile -Template $template -Selection $selection -Rules $Rules -Now $Now -ActiveOnly 3>&1)
    Assert-Choice ($result.Count -eq $Warnings + 1 -and $result[-1] -is [string]) 'Unexpected profile or warnings'
    for ($i = 0; $i -lt $Warnings; $i++) {
        $pattern = if ($Now -eq $fresh) { '有效期' } else { '已过期' }
        Assert-Choice ($result[$i] -is [Management.Automation.WarningRecord] -and $result[$i].Message -match $pattern) 'Expiry warning'
    }
    return $result[-1]
}

function Assert-ChoiceOrder([string]$Head, [string[]]$Keys, [switch]$Addresses) {
    $planes = if ($Addresses) { 'literal','lookup' } else { 'route','dns','filter' }
    foreach ($plane in $planes) {
        $previous = -1
        foreach ($key in $Keys) {
            $needle = switch ($plane) {
                'dns'    { "    'rule-set:$key':" }
                'filter' { "    - 'RULE-SET,$key," }
                default  { "  - RULE-SET,$key," }
            }
            $first = $Head.IndexOf($needle, [StringComparison]::Ordinal)
            $position = $first
            if ($plane -eq 'lookup') {
                $position = $Head.LastIndexOf($needle, [StringComparison]::Ordinal)
                Assert-Choice ($position -gt $first) "Missing lookup rule $key"
            }
            Assert-Choice ($position -gt $previous) "Missing or misplaced $plane rule $key"
            $previous = $position
        }
    }
}

function Test-ChoiceSearch {
    $stun = $options['geosite-category-stun']
    $ordinary = $options['geosite-youtube']
    $many = $selection.options | Where-Object { $_.covered_by.Count -gt 3 } | Select-Object -First 1
    Assert-Choice (($stun.covered_by -join ',') -ceq 'rtc-cn,rtc-world') 'STUN must retain both fixed routes'
    Assert-Choice ($many -and -not $ordinary.covered_by) 'Expected covered and selectable options'
    $examples = @($stun,$ordinary,$many)
    foreach ($entry in $examples) {
        $table = Show-CTExcelRules -Options $examples -FindRule $entry.id -WarningVariable notices -WarningAction SilentlyContinue |
            Out-String -Width 240
        Assert-Choice ($table.Contains($entry.id)) "Rule search omitted $($entry.id)"
        if ($entry.covered_by) {
            $first = @($entry.covered_by | Select-Object -First 3) -join '、'
            Assert-Choice ($notices.Count -eq 1 -and $notices[0].Message.Contains($entry.id) -and
                $notices[0].Message.EndsWith("优先规则包括 $first。")) "Coverage warning for $($entry.id)"
        } else {
            Assert-Choice ($notices.Count -eq 0) "Unexpected warning for $($entry.id)"
        }
    }
}

function Test-ChoiceOverrides([string]$Text, [hashtable]$Changes) {
    $head = Get-ChoiceHeader $Text
    $rows = Get-ChoiceRoutes $head
    Test-ChoicePayloads $Text $head $rows
    $expected = $baseline.Clone()
    foreach ($id in $Changes.Keys) {
        $opt = $options[$id]
        $target = $Changes[$id]
        foreach ($key in $opt.parts) {
            $index = $head.IndexOf("  - RULE-SET,$key,", [StringComparison]::Ordinal)
            Assert-Choice ($index -gt 0) "Selected rule missing $key"
            if ($opt.anchor) {
                $anchor = $head.IndexOf("  - RULE-SET,$($opt.anchor),", [StringComparison]::Ordinal)
                Assert-Choice ($index -lt $anchor) "Anchor position $key"
            }
            if ($original[$key].IP) {
                $expected[$key] = "$target,no-resolve|"
                if ($id -like 'geoip-*' -or $id -eq 'extra:cn-bgp-agreement' -or $baseline[$key] -like '*no-resolve|*|') {
                    $expected[$key] += "$target|"
                }
                Assert-Choice (-not $head.Contains("'rule-set:$key'")) "IP rule used for DNS $key"
            } else {
                $expected[$key] = "$target|"
                $server = if ($target -eq 'REJECT') { 'blocked' } elseif ($target -eq '校园网') { 'campus_public' } else { 'roaming' }
                $mode = if ($target -eq 'REJECT' -or $id -in 'PfGithub','PfGithubCopilot' -or $githubNames.ContainsKey($id)) { 'real-ip' } else { 'fake-ip' }
                Assert-Choice ($head -cmatch "(?m)^    'rule-set:$key': [*&]$server$") "DNS policy $key"
                Assert-Choice ($head.Contains("    - 'RULE-SET,$key,$mode'`n")) "DNS answer mode $key"
            }
        }
    }
    Assert-Choice ($rows.Count -eq $expected.Count) 'Unexpected provider activated'
    foreach ($key in $expected.Keys) {
        Assert-Choice ($rows[$key] -ceq $expected[$key]) "Unexpected routing $key"
    }
}

function Test-ChoiceCopilot {
    # Four platform choices x independent AI/GitHub extensions. Rebuild
    # the real header only; full templates are exercised in Test-ChoicePriority.
    $probe = $header + "rule-providers:`n"
    $targets = @{ default='CTExcel热点'; hotspot='CTExcel热点'; campus='校园网'; reject='REJECT' }
    $servers = @{ default='roaming'; hotspot='roaming'; campus='campus_public'; reject='blocked' }
    $passed = $blocked = 0
    foreach ($pick in 'default','campus','hotspot','reject') {
        foreach ($ai in $false,$true) {
            foreach ($dev in $false,$true) {
                $items = @()
                if ($pick -ne 'default') { $items += "PfGithubCopilot=$pick" }
                if ($ai) { $items += 'ext:ai-copilot=hotspot' }
                if ($dev) { $items += 'ext:dev-github=hotspot' }
                $rules = $items -join ','
                $conflict = $ai -and $pick -in 'campus','reject'
                try {
                    $result = Select-CTExcelProfile -Template $probe -Selection $selection -Now $fresh -Rebuild -Rules $rules
                } catch {
                    if (-not $conflict -or $_.Exception.Message -notmatch '同一服务') { throw }
                    $blocked++
                    continue
                }
                Assert-Choice (-not $conflict) "Accepted conflicting picks $rules"
                Assert-Choice ($result.Contains("  - RULE-SET,pfgithubcopilot,$($targets[$pick])`n")) "Copilot route $rules"
                Assert-Choice ($result -cmatch "(?m)^    'rule-set:pfgithubcopilot': [*&]$($servers[$pick])$") "Copilot DNS $rules"
                $sequence = @()
                foreach ($key in $options['ext:ai-copilot'].parts) {
                    Assert-Choice ($result.Contains("  - RULE-SET,$key,CTExcel热点`n") -eq $ai) "Copilot opt-in $rules"
                    if ($ai) { $sequence += $key }
                }
                $sequence += 'pfgithubcopilot'
                foreach ($key in $options['ext:dev-github'].parts) {
                    Assert-Choice ($result.Contains("  - RULE-SET,$key,CTExcel热点`n") -eq $dev) "GitHub opt-in $rules"
                    if ($dev) { $sequence += $key }
                }
                $sequence += 'pfgithub'
                Assert-ChoiceOrder $result $sequence
                $passed++
            }
        }
    }
    Assert-Choice ($passed -eq 12 -and $blocked -eq 4) 'Copilot matrix incomplete'
    Write-Host "Copilot choices - $passed accepted, $blocked conflicts rejected"
}

# Compare the emitted typed conditions, including classical DOMAIN-REGEX
# siblings. Provider names do not determine behavior after storage projection.
function Add-AppChoiceProvider([string]$Key, [string]$Body, $Terms) {
    $lines = $Body.Split([char]10)
    Assert-Choice ($lines.Count -ge 6 -and $lines[0] -ceq "  ${Key}:" -and $lines[1] -ceq '    type: inline' -and
        $lines[3] -ceq '    payload:' -and $lines[-1] -ceq '') "Invalid inline app provider $Key"
    if ($lines[2] -ceq '    behavior: domain') {
        $kind = 'domain'
        $format = "^      - '(?:\+\.)?[a-z0-9_-]+(?:\.[a-z0-9_-]+)*'$"
    } elseif ($lines[2] -ceq '    behavior: classical') {
        $kind = 'classical'
        $format = "^      - 'DOMAIN-REGEX,[^,'\r\n]+'$"
    } else {
        throw "$caseName - Unsupported app provider $Key"
    }
    for ($n = 4; $n -lt $lines.Count - 1; $n++) {
        $line = $lines[$n]
        Assert-Choice ($line -cmatch $format) "Invalid $kind app condition in $Key"
        Assert-Choice ($Terms.Add("$kind|$line")) "Duplicate $kind app condition in $Key"
    }
}

function Test-ChoiceAppOverlaps {
    $checks = ConvertFrom-CTExcelJson (Read-CTExcelFile (Join-Path $Root 'data\checks.json') 16MB)
    if ($null -eq $checks.regression.app_endpoints) { return }

    # Negative controls for the provider reader, which must never skip a
    # non-domain rule or collapse an expression into a literal domain.
    $sample = "  sample:`n    type: inline`n    behavior: classical`n    payload:`n      - 'DOMAIN-REGEX,^a\.test$'`n"
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    Add-AppChoiceProvider 'sample' $sample $seen
    Assert-Choice ($seen.Count -eq 1 -and $seen.Contains("classical|      - 'DOMAIN-REGEX,^a\.test$'")) 'Lost app expression'
    foreach ($invalid in @(
        $sample.Replace('classical','ipcidr')
        $sample.Replace('classical','unknown')
        $sample.Replace('classical','domain')
        $sample.Replace('DOMAIN-REGEX','DOMAIN-SUFFIX')
        $sample.Replace('^a\.test$','')
        ($sample + "      - 'IP-CIDR,192.0.2.0/24'`n")
    )) {
        $terms = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        try { Add-AppChoiceProvider 'sample' $invalid $terms }
        catch {
            if ($_.Exception.Message -notmatch 'Unsupported app provider|Invalid (domain|classical) app condition') { throw }
            continue
        }
        throw 'Unexpected app matcher accepted'
    }

    # Only these reviewed services have both an original GeoSite and an
    # expanded platform. Never infer a relationship from a shared suffix.
    $families = [ordered]@{
        PfAlibabaIntl       = @('geosite-alibaba@!cn')
        PfAliyunIntl        = @('geosite-aliyun@!cn')
        PfApple             = @('geosite-apple')
        PfAppleIntelligence = @('geosite-apple-intelligence','ext:apple-intelligence')
        PfAzure             = @('geosite-azure')
        PfChinamobileIntl   = @('geosite-chinamobile@!cn')
        PfGithubCopilot     = @('geosite-github-copilot','ext:ai-copilot')
        PfMicrosoft         = @('geosite-microsoft')
        PfMojang            = @('geosite-mojang')
        PfSignal            = @('geosite-signal','ext:im-signal')
        PfXbox              = @('geosite-xbox')
    }
    # A current replay requires both pairs, even if a whole option pair was lost.
    $regional = @('PfRoborock','PfSuno')
    if ($null -ne $checks.regression.platform_regions) {
        foreach ($platform in $regional) {
            $site = 'geosite-' + $platform.Substring(2).ToLowerInvariant()
            Assert-Choice ($options[$platform].current -eq 'hotspot' -and -not $options[$platform].anchor -and
                $options[$site].current -eq 'off' -and $options[$site].anchor -ceq $platform.ToLowerInvariant()) "Unexpected regional choice $platform"
            $families[$platform] = @($site)
        }
    }
    $probe = $header + "rule-providers:`n"
    $targets = @{ hotspot='CTExcel热点'; campus='校园网'; reject='REJECT' }
    $servers = @{ hotspot='roaming'; campus='campus_public'; reject='blocked' }

    function Get-AppChoiceTerms([string]$Id) {
        $terms = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach ($key in $options[$Id].parts) {
            $part = $original[$key]
            Assert-Choice ($null -ne $part) "Missing provider $key for $Id"
            $body = $template.Substring($part.Start,$part.Size)
            Add-AppChoiceProvider $key $body $terms
        }
        Assert-Choice ($terms.Count -gt 0) "Missing app domains for $Id"
        return ,$terms
    }

    function Assert-AppChoice([string[]]$Family, [string[]]$Picks, [string]$Via) {
        $rules = ($Picks | ForEach-Object { "$_=$Via" }) -join ','
        $head = Select-CTExcelProfile -Template $probe -Selection $selection -Rules $rules -Now $fresh -Rebuild -WarningAction Stop
        if ($Family[0] -cin $regional) {
            $order = @('reviewed-cn')
            if ($Family[1] -cin $Picks) { $order += $options[$Family[1]].parts }
            $order += @($Family[0].ToLowerInvariant(),'hong-kong')
            Assert-ChoiceOrder $head $order
            Assert-Choice ($head.Contains("  - RULE-SET,reviewed-cn,校园网`n") -and
                $head.Contains("    'rule-set:reviewed-cn': *campus_public`n") -and
                $head.Contains("    - 'RULE-SET,reviewed-cn,fake-ip'`n")) "Changed regional priority for $rules"
        }
        foreach ($id in $Family) {
            $opt = $options[$id]
            $pick = if ($id -cin $Picks) { $Via } else { $opt.current }
            foreach ($key in $opt.parts) {
                if ($pick -eq 'off') {
                    Assert-Choice (-not $head.Contains("  - RULE-SET,$key,")) "Enabled unselected $id for $rules"
                    continue
                }
                $mode = if ($pick -eq 'reject' -or $id -eq 'PfGithubCopilot' -or $githubNames.ContainsKey($id)) { 'real-ip' } else { 'fake-ip' }
                Assert-Choice ($head.Contains("  - RULE-SET,$key,$($targets[$pick])`n")) "Route $key for $rules"
                Assert-Choice ($head -cmatch "(?m)^    'rule-set:$key': [*&]$($servers[$pick])$") "DNS $key for $rules"
                Assert-Choice ($head.Contains("    - 'RULE-SET,$key,$mode'`n")) "Address mode $key for $rules"
                if ($opt.anchor) { Assert-ChoiceOrder $head @($key,$opt.anchor) }
            }
        }
    }

    $singles = $aligned = $blocked = 0
    foreach ($owner in $families.Keys) {
        $family = @($owner) + $families[$owner]
        $payload = @{}
        foreach ($id in $family) {
            $payload[$id] = Get-AppChoiceTerms $id
            Assert-Choice ($payload[$id].IsSubsetOf($payload[$owner])) "Review changed relationship $owner / $id"
            if ($id -clike 'geosite-*') {
                foreach ($term in $payload[$owner]) {
                    if ($term.StartsWith('classical|')) {
                        Assert-Choice ($payload[$id].Contains($term)) "Missing shared app expression for $owner / $id"
                    }
                }
            }
        }
        for ($i = 0; $i -lt $family.Count; $i++) {
            $left = $family[$i]
            foreach ($via in $options[$left].via) {
                Assert-AppChoice $family @($left) $via
                $singles++
            }
            for ($j = $i + 1; $j -lt $family.Count; $j++) {
                $right = $family[$j]
                # The Copilot and Apple Intelligence packs overlap only part of the original GeoSite.
                Assert-Choice ($payload[$left].Overlaps($payload[$right])) "Review disjoint options $left / $right"
                $same = $split = 0
                foreach ($a in $options[$left].via) {
                    foreach ($b in $options[$right].via) {
                        if ($a -eq $b) {
                            Assert-AppChoice $family @($left,$right) $a
                            $same++
                        } else {
                            Assert-ChoiceRejected "$left=$a,$right=$b" '同一服务'
                            $split++
                        }
                    }
                }
                Assert-Choice ($same -and $split) "Incomplete direction tests for $left / $right"
                $aligned += $same
                $blocked += $split
            }
        }
    }
    Write-Host "Reviewed app choices - $singles single, $aligned aligned, $blocked conflicts rejected"

    # Reuse one header per allowed uplink for identical three-way sets.
    $batches = @{ campus=@(); hotspot=@() }
    $linked = $checks.choice_priority.same_packs
    Assert-Choice ($null -ne $linked) 'Missing reviewed extension groups'
    $related = $rejected = 0
    foreach ($entry in $linked.PSObject.Properties) {
        $pack = $entry.Name
        $owner = $entry.Value
        $site = 'geosite-' + $owner.Substring(2).ToLowerInvariant()
        $items = Get-AppChoiceTerms $pack
        $via = if ($pack -eq 'ext:mesh-tailscale') { 'campus' } else { 'hotspot' }
        Assert-Choice (($options[$pack].via -join ',') -ceq $via) "Unexpected choice for $pack"
        foreach ($other in $owner,$site) {
            Assert-Choice ($items.SetEquals((Get-AppChoiceTerms $other))) "Changed exact coverage $pack / $other"
            foreach ($otherVia in $options[$other].via) {
                if ($otherVia -ne $via) {
                    Assert-ChoiceRejected "$pack=$via,$other=$otherVia" '同一服务'
                    $rejected++
                }
            }
        }
        $batches[$via] += @($owner,$site,$pack)
        $related++
    }
    foreach ($via in 'campus','hotspot') {
        if ($batches[$via].Count) { Assert-AppChoice $batches[$via] $batches[$via] $via }
    }
    Write-Host "Matched extension choices - $related triples, $rejected conflicts rejected"
}

function Test-ChoicePriority {
    Test-ChoiceSearch
    # Inspect the generated rules separately from the metadata used to choose their insertion points.
    $rules = 'geosite-youtube=campus,geoip-telegram=campus,geosite-category-stun=reject'
    $changes = @{ 'geosite-youtube'='校园网'; 'geoip-telegram'='校园网'; 'geosite-category-stun'='REJECT' }
    foreach ($id in @($githubNames.Keys) + @('ext:dev-npm','geosite-github@telemetry')) {
        $rules += ",$id=hotspot"
        $changes[$id] = 'CTExcel热点'
    }
    $profile = Select-CTExcelProfile -Template $template -Selection $selection -Rules $rules -ActiveOnly -Now $fresh `
        -WarningVariable notices -WarningAction SilentlyContinue
    Assert-Choice ($notices.Count -eq 1 -and $notices[0].Message -match 'geosite-category-stun.*完全覆盖.*rtc-cn、rtc-world') 'STUN warning'
    Test-ChoiceOverrides $profile $changes
    $head = Get-ChoiceHeader $profile
    foreach ($id in $githubNames.Keys) {
        $owner = $githubNames[$id]
        $reference = $original[$owner]
        $domains = $template.Substring($reference.Start,$reference.Size)
        foreach ($key in $options[$id].parts) {
            Assert-ChoiceOrder $head @($key,$owner)
            $part = $original[$key]
            $items = $template.Substring($part.Start,$part.Size)
            Assert-Choice ($items.Contains('    behavior: domain')) "Unexpected matcher for $id"
            foreach ($line in ($items -split "`n" | Where-Object { $_.StartsWith('      - ') })) {
                Assert-Choice ($domains.Contains("`n$line`n")) "$id has a domain outside $owner - $line"
            }
        }
    }
    foreach ($key in $options['geosite-youtube'].parts) {
        Assert-ChoiceOrder $head @('pfwechat','local-net','pfeducationbistu','pftaboola','ads-cn-extra','pfadssafe',$key,'pfyoutube')
    }
    foreach ($key in $options['geosite-category-stun'].parts) {
        Assert-ChoiceOrder $head @('rtc-cn','rtc-world',$key)
    }
    foreach ($key in $options['geoip-telegram'].parts) {
        Assert-ChoiceOrder $head @('campus-private-ip','pfwechat-v4','pfeducationbistu-v4',$key,'pftelegram-v4','pftelegram-v6') -Addresses
        Assert-Choice ($head.IndexOf("  - RULE-SET,$key,") -gt $head.IndexOf('  - RULE-SET,pfadssafe,REJECT')) 'GeoIP before ad protection'
    }
    # Removing only the inserted names must recover every original DNS, filter and route line, in order.
    $parts = ($changes.Keys | ForEach-Object { $options[$_].parts } | ForEach-Object { [regex]::Escape($_) }) -join '|'
    $rest = [regex]::Replace($head, "(?m)^(?:  - RULE-SET,|    - 'RULE-SET,|    'rule-set:)(?:$parts)[,'][^\n]*\n", '')
    Assert-Choice ($header.Equals($rest,[StringComparison]::Ordinal)) 'Priority override changed existing rules'
    Test-ChoiceCore $profile -DualStack
    $profile = Select-CTExcelProfile -Template $template -Selection $selection -ActiveOnly -Now $fresh `
        -Rules 'PfGithubCopilot=campus,ext:dev-github=hotspot'
    Test-ChoiceOverrides $profile @{ 'PfGithubCopilot'='校园网'; 'ext:dev-github'='CTExcel热点' }
    $head = Get-ChoiceHeader $profile
    foreach ($part in $options['ext:dev-github'].parts) {
        Assert-ChoiceOrder $head @('pfgithubcopilot',$part,'pfgithub')
    }
    $profile = Select-CTExcelProfile -Template $template -Selection $selection -ActiveOnly -Now $fresh `
        -Rules 'PfGithubCopilot=hotspot,ext:ai-copilot=hotspot'
    Test-ChoiceOverrides $profile @{ 'PfGithubCopilot'='CTExcel热点'; 'ext:ai-copilot'='CTExcel热点' }
}

function Test-ChoiceLineEndings([string]$Text) {
    # Reuse the active template to keep this check small. Add a dormant
    # provider so that active-only has to drop exactly one CRLF block.
    $extra = "  fixture-off:`n    type: inline`n    behavior: domain`n    payload:`n      - 'unused.invalid'`n"
    $windows = ($Text + $extra).Replace("`n", "`r`n")
    $rules = 'PfGithub=campus'
    $expected = (Select-CTExcelProfile -Template $Text -Selection $selection -Rules $rules).Replace("`n", "`r`n")
    foreach ($minimal in $true, $false) {
        $profile = Select-CTExcelProfile -Template $windows -Selection $selection -Rules $rules -ActiveOnly:$minimal
        if (-not $minimal) { $expected += $extra.Replace("`n", "`r`n") }
        Assert-Choice ($profile.Equals($expected, [StringComparison]::Ordinal)) "CRLF differed for ActiveOnly=$minimal"
    }
}

function Test-ChoiceServiceGuards {
    # Replay the generated header against the same inline payloads checked by Test-ChoicePayloads.
    $probe = $header + "rule-providers:`n"
    $feeds = 'ext:balanced-combined','ext:phishing-active'
    $rules = ($feeds | ForEach-Object { "$_=reject" }) -join ','
    $manual = "$rules,PfAdobe=campus,PfZoho=campus"
    $devices = $rules + ',ext:native-xiaomi=reject,ext:native-huawei=reject,ext:native-tiktok-extended=reject'
    # Replay the same user choices at the later expiry, regardless of which feed ends first.
    $expiredManual = Select-CTExcelProfile $probe $selection $manual -Now $bothExpired `
        -WarningVariable notices -WarningAction SilentlyContinue
    Assert-Choice ($notices.Count -eq $feeds.Count) 'Unexpected manual expiry warning count'
    foreach ($id in $feeds) {
        $expired = @($notices | Where-Object { $_.Message.StartsWith("$id 已过期", [StringComparison]::Ordinal) })
        Assert-Choice ($expired.Count -eq 1) "Expected one manual expiry warning for $id"
    }
    $heads = [ordered]@{
        default = $header
        enhanced = Select-CTExcelProfile $probe $selection $rules -Now $fresh -WarningAction SilentlyContinue
        expired = Select-CTExcelProfile $probe $selection 'ext:balanced-combined=reject' -Now $balanced -WarningAction SilentlyContinue
        manual = Select-CTExcelProfile $probe $selection $manual -Now $fresh -WarningAction SilentlyContinue
        adobe_only = Select-CTExcelProfile $probe $selection "$rules,PfAdobe=campus" -Now $fresh -WarningAction SilentlyContinue
        zoho_only = Select-CTExcelProfile $probe $selection "$rules,PfZoho=campus" -Now $fresh -WarningAction SilentlyContinue
        manual_expired = $expiredManual
        plus = Select-CTExcelProfile $probe $selection 'ext:global-pro-plus=reject' -Now $fresh -WarningAction SilentlyContinue
        phishing = Select-CTExcelProfile $probe $selection 'ext:phishing-active=reject' -Now $fresh -WarningAction SilentlyContinue
        devices = Select-CTExcelProfile $probe $selection $devices -Now $fresh -WarningAction SilentlyContinue
    }
    $OutputEncoding = [Text.UTF8Encoding]::new($false)
    $heads | ConvertTo-Json -Compress | python -B -X utf8 (Join-Path $PSScriptRoot 'service_profiles.py') $Root
    Assert-Choice ($LASTEXITCODE -eq 0) 'Service first-hit regression'
}

function Test-ChoiceWindows {
    # Only the generated header determines which groups are enabled. Avoid
    # copying the entire catalog for each boundary, then test the full
    # templates and native parser separately below.
    $probe = $header + "rule-providers:`n"
    function Assert-Window([datetime]$At, [string]$Notice, [bool]$Enabled) {
        $result = Select-CTExcelProfile -Template $probe -Selection $selection -Rules "$id=reject" -Now $At `
            -WarningVariable warnings -WarningAction SilentlyContinue
        Assert-Choice ($warnings.Count -eq 1 -and $warnings[0].Message -match $Notice) "$id warning at $At"
        $rows = Get-ChoiceRoutes $result
        $expected = $baseline.Count
        foreach ($part in $opt.parts) {
            Assert-Choice ($rows.ContainsKey($part) -eq $Enabled) "$id membership at $At"
            if ($Enabled) { $expected++ }
        }
        foreach ($replacement in 'ext:global-pro','ext:cn-app-lite') {
            $keep = $id -eq 'ext:balanced-combined' -and -not $Enabled
            foreach ($part in $options[$replacement].parts) {
                Assert-Choice ($rows.ContainsKey($part) -eq $keep) "$id alternative $part at $At"
                if ($keep) { $expected++ }
            }
        }
        Assert-Choice ($rows.Count -eq $expected) "$id unexpected provider at $At"
    }
    foreach ($id in 'ext:phishing-active','ext:gateway-threat-ipv4','ext:threat-mini','ext:threat-medium','ext:balanced-combined') {
        $opt = $options[$id]
        Assert-Choice ($opt.source_utc -and $opt.expires) "Missing validity window for $id"
        $start = Get-ChoiceUtc $opt.source_utc
        $end = Get-ChoiceUtc $opt.expires
        Assert-Choice ($start -lt $end) "Reversed validity window for $id"
        Assert-Window $start.AddHours(-1) '尚未生效' $false
        Assert-Window $start '有效期' $true
        Assert-Window $end.AddTicks(-1) '有效期' $true
        Assert-Window $end '已过期' $false
        $originalStart = $opt.source_utc
        try {
            $opt.source_utc = $start.ToLocalTime()
            Assert-Window $start.AddTicks(-1) '尚未生效' $false
            Assert-Window $start '有效期' $true
            foreach ($invalid in @($null,'invalid',$end.ToString('o'))) {
                $opt.source_utc = $invalid
                Assert-Window $start '起止时间' $false
            }
        } finally { $opt.source_utc = $originalStart }
    }
}

$caseName = 'Local bundle'
$data = Read-CTExcelSnapshotData (Read-CTExcelFile (Join-Path $Root 'data\sources.json') 4MB) (Read-CTExcelFile (Join-Path $Root 'data\rules.template') 256MB)
$selection = $data.Metadata.selection
$template = [Text.Encoding]::UTF8.GetString($data.TemplateBytes)
$data = $null
$options = @{}
foreach ($opt in $selection.options) { $options.Add($opt.id, $opt) }
$githubNames = @{
    'geosite-github'='pfgithub'; 'ext:dev-github'='pfgithub'
    'geosite-github-copilot'='pfgithubcopilot'; 'ext:ai-copilot'='pfgithubcopilot'
}
foreach ($id in 'PfYoutube','PfGithub','geosite-google@cn','geoip-jp','geoip-ad','extra:cn-bgp-agreement','ext:balanced-combined','ext:phishing-active') {
    Assert-Choice ($options.ContainsKey($id)) "Missing option $id"
}
foreach ($id in 'geosite-youtube','geoip-telegram','geosite-category-stun') {
    Assert-Choice ($options.ContainsKey($id)) "Missing priority option $id"
}
$balanced = Get-ChoiceUtc $options['ext:balanced-combined'].expires
$phishing = Get-ChoiceUtc $options['ext:phishing-active'].expires
$balancedStart = Get-ChoiceUtc $options['ext:balanced-combined'].source_utc
$phishingStart = Get-ChoiceUtc $options['ext:phishing-active'].source_utc
$firstExpiry,$bothExpired = $balanced,$phishing | Sort-Object
$latestStart = ($balancedStart,$phishingStart | Sort-Object | Select-Object -Last 1)
Assert-Choice ($latestStart -lt $firstExpiry) (
    'No common UTC validity window for ext:balanced-combined [{0:o}, {1:o}) and ext:phishing-active [{2:o}, {3:o})' -f
    $balancedStart,$balanced,$phishingStart,$phishing)
$fresh = $firstExpiry.AddSeconds(-1)
if ($fresh -lt $latestStart) { $fresh = $latestStart }
# Some JSON parsers return a UTC DateTime, others return the original ISO string.
# The first expiry must still be active one second before the cut-off and inactive at it.
if ($phishing -le $balanced) {
    $options['ext:phishing-active'].expires = $phishing
    $options['ext:balanced-combined'].expires = $balanced.ToString('o')
} else {
    $options['ext:balanced-combined'].expires = $balanced
    $options['ext:phishing-active'].expires = $phishing.ToString('o')
}
$header = Get-ChoiceHeader $template
$baseline = Get-ChoiceRoutes $header
$original = Get-ChoiceProviders $template $header.Length
$caseName = 'Invalid choices'
Assert-ChoiceRejected 'PfYoutube=campus,pfyoutube=hotspot' '重复'
Assert-ChoiceRejected 'PfYoutube=campus # comment' '格式'
Assert-ChoiceRejected 'PfYoutube=proxy' '格式'
Assert-ChoiceRejected 'PfYoutube=campus,DOMAIN-SUFFIX,invalid.invalid,REJECT' '格式'
Assert-ChoiceRejected 'campus-private-ip=reject' '不允许'
Assert-ChoiceRejected 'unknown:missing=campus' '不允许'
Assert-ChoiceRejected 'ext:phishing-active=campus' '不支持'
Assert-ChoiceRejected 'PfSteamDownloadWorld=reject,ext:games-steam-download=campus' '同一服务'
Assert-ChoiceRejected 'PfAppleUpdate=campus,ext:apple-update=hotspot' '同一服务'
Assert-ChoiceRejected 'PfGithubCopilot=campus,ext:ai-copilot=hotspot' '同一服务'
Assert-ChoiceRejected 'EXT:AI-COPILOT=hotspot,pfgithubcopilot=reject' '同一服务'
Assert-ChoiceRejected 'geosite-youtube=campus,PfYoutube=hotspot' '同一服务'
foreach ($pair in $selection.exclusive) {
    Assert-ChoiceRejected ("{0}={1},{2}={3}" -f $pair[0],$options[$pair[0]].via[0],$pair[1],$options[$pair[1]].via[0]) '互斥'
}
Assert-Choice ($selection.exclusive.Count -gt 0) 'Missing conflict tests'
$caseName = 'Copilot priority'
Test-ChoiceCopilot
$caseName = 'Overlapping app selections'
Test-ChoiceAppOverlaps
$caseName = 'Time-limited feeds'
Test-ChoiceWindows
$caseName = 'Service endpoints'
Test-ChoiceServiceGuards

$scratch = Join-Path $ScratchRoot ('choices-' + [guid]::NewGuid().ToString('N'))
$scratch = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($scratch)
$fixture = Join-Path $scratch 'fixture.yaml'
[void][IO.Directory]::CreateDirectory($scratch)
try {
    $caseName = 'All providers'
    $rebuilt = Select-CTExcelProfile -Template $template -Selection $selection -Rules '' -Rebuild
    Assert-Choice ($template.Equals($rebuilt, [StringComparison]::Ordinal)) 'Default rebuild differs from the bundle'
    $rebuilt = $null
    [GC]::Collect()
    Write-Host "$caseName - $($original.Count) providers, $($options.Count) options, $($selection.exclusive.Count) exclusions"
    Test-ChoiceCore $template

    $caseName = 'Active only'
    $active = Get-ChoiceVariant '' $fresh 0
    $activeHead = Get-ChoiceHeader $active
    Assert-Choice ($header.Equals($activeHead, [StringComparison]::Ordinal)) 'Default DNS, fake IP, route order or target changed'
    Test-ChoicePayloads $active $activeHead $baseline
    Test-ChoiceCore $active
    Test-ChoiceLineEndings $active

    $caseName = 'Expired phishing feed'
    $expired = Get-ChoiceVariant 'ext:phishing-active=reject' $phishing 1
    Assert-Choice ($expired.Equals($active, [StringComparison]::Ordinal)) 'Expired feed remained active'
    $expired = $active = $null

    $caseName = 'Expired combined feed'
    $fallback = Get-ChoiceVariant 'ext:balanced-combined=reject' $balanced 1
    Test-ChoiceOverrides $fallback @{ 'ext:global-pro'='REJECT'; 'ext:cn-app-lite'='REJECT' }
    $fallback = $null
    [GC]::Collect()

    $caseName = 'Metered hotspot'
    $meteredRules = [IO.File]::ReadAllText((Join-Path $PSScriptRoot '..\Choices.metered.txt'))
    $metered = Get-ChoiceVariant $meteredRules $fresh 0
    $meteredChanges = @{}
    foreach ($row in ($meteredRules -split '[\r\n]')) {
        if (-not $row -or $row.StartsWith('#')) { continue }
        $key,$direction = $row -split '='
        Assert-Choice ($direction -in 'campus','reject') 'A roaming-saving choice selected the hotspot'
        $meteredChanges[$key] = if ($direction -eq 'campus') { '校园网' } else { 'REJECT' }
    }
    Test-ChoiceOverrides $metered $meteredChanges
    $meteredHeader = Get-ChoiceHeader $metered
    Assert-ChoiceOrder $meteredHeader @('pfsteamdownloadcn','ext-games-steam-download-001','pfsteamdownloadworld','pfsteamstore','pfsteamcommunity')
    Assert-Choice ($meteredHeader.Contains('  - RULE-SET,ext-games-steam-download-001,校园网')) 'Steam download priority'
    Assert-Choice ($meteredHeader.Contains('  - RULE-SET,pfsteamstore,CTExcel热点')) 'Store route changed'
    Assert-Choice ($meteredHeader.Contains('  - RULE-SET,pfsteamcommunity,CTExcel热点')) 'Community route changed'
    Test-ChoiceCore $metered
    $metered = $null
    $caseName = 'GeoSite and GeoIP priority'
    Test-ChoicePriority

    $caseName = 'Enabled overrides'
    $rules = "  # Examples only, PfYoutube=reject, PfGithub=hotspot`r`nPfYoutube=campus,PfGithub=campus`n" +
             "ext:balanced-combined=reject,ext:phishing-active=reject`n" +
             "geosite-google@cn=campus, geoip-jp = hotspot,geoip-ad=campus,extra:cn-bgp-agreement=campus"
    $selected = Get-ChoiceVariant $rules $fresh 2
    Test-ChoiceOverrides $selected @{
        'PfYoutube'='校园网'; 'PfGithub'='校园网'; 'geosite-google@cn'='校园网'; 'geoip-jp'='CTExcel热点'
        'geoip-ad'='校园网'; 'extra:cn-bgp-agreement'='校园网'
        'ext:balanced-combined'='REJECT'; 'ext:phishing-active'='REJECT'
    }
    Test-ChoiceCore $selected -Overrides
} finally {
    foreach ($name in 'fixture.yaml','cache.db') {
        $file = Join-Path $scratch $name
        if ([IO.File]::Exists($file)) { [IO.File]::Delete($file) }
    }
    if ([IO.Directory]::GetFileSystemEntries($scratch).Length -eq 0) { [IO.Directory]::Delete($scratch) }
}
Write-Output "Offline choices passed (PowerShell $($PSVersionTable.PSVersion))."
