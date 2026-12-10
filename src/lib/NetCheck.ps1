#region NemesIIS check (CVE-2026-142748, .NET Framework). Read-only.

function New-AltecCheckItem {
    param([string]$Component, [string]$KB, [string]$Kind, $Fixed)
    return [pscustomobject]@{ Component = $Component; KB = $KB; Kind = $Kind; Fixed = $Fixed; FixedText = "$Fixed"; Found = ''; KBListed = $false; State = '' }
}

function Get-AltecNetPlan {
    # What this server should have, given its OS build and installed .NET versions. No system access.
    param([int]$Build, [string]$Net4Line, [bool]$Has35)
    $fix   = $AltecPatch.NetFixed
    $lcu   = $AltecPatch.Net2016LcuKB
    $items = New-Object System.Collections.Generic.List[object]

    if ($Build -eq 26100) {
        $items.Add((New-AltecCheckItem '.NET 4.8.1' 'KB5137282' 'v4' $fix.V4_481))
        if ($Has35) { $items.Add((New-AltecCheckItem '.NET 3.5' 'KB5137282' 'v2' $fix.V2_2022)) }
    }
    elseif ($Build -eq 20348) {
        if ($Net4Line -eq '4.8.1') {
            $items.Add((New-AltecCheckItem '.NET 4.8.1' 'KB5137284' 'v4' $fix.V4_481))
            if ($Has35) { $items.Add((New-AltecCheckItem '.NET 3.5' 'KB5137284' 'v2' $fix.V2_2022)) }
        } else {
            $items.Add((New-AltecCheckItem '.NET 4.8' 'KB5137287' 'v4' $fix.V4_48))
            if ($Has35) { $items.Add((New-AltecCheckItem '.NET 3.5' 'KB5137287' 'v2' $fix.V2_2022)) }
        }
    }
    elseif ($Build -eq 17763) {
        if ($Net4Line -eq '4.8' -or $Net4Line -eq '4.8.1') {
            $items.Add((New-AltecCheckItem '.NET 4.8' 'KB5137289' 'v4' $fix.V4_48))
            if ($Has35) { $items.Add((New-AltecCheckItem '.NET 3.5' 'KB5137289' 'v2' $fix.V2_2019)) }
        } else {
            $items.Add((New-AltecCheckItem '.NET 4.7.2' 'KB5137290' 'v4' $fix.V4_47))
            if ($Has35) { $items.Add((New-AltecCheckItem '.NET 3.5' 'KB5137290' 'v2' $fix.V2_2019)) }
        }
    }
    elseif ($Build -eq 14393) {
        $items.Add((New-AltecCheckItem 'OS cumulative update' $lcu 'ubr' $null))
        if ($Net4Line -eq '4.8') { $items.Add((New-AltecCheckItem '.NET 4.8' 'KB5137295' 'v4' $fix.V4_48)) }
        else                     { $items.Add((New-AltecCheckItem '.NET 4.6.2-4.7.2' $lcu 'v4' $fix.V4_47)) }
        if ($Has35)              { $items.Add((New-AltecCheckItem '.NET 3.5' $lcu 'v2' $fix.V2_2016)) }
    }
    return $items.ToArray()
}

function Resolve-AltecNetItemState {
    # Decides one item's state from the evidence. No system access.
    #   $FoundVersion  highest .NET file version found on disk for the item's servicing line, or $null
    param($Item, $FoundVersion, [int]$Ubr, [bool]$RebootPending)
    $lcuUbr = $AltecPatch.Net2016LcuUbr
    $ok     = $null

    if ($Item.Kind -eq 'ubr') {
        $ok             = ($Ubr -ge $lcuUbr)
        $Item.Found     = "14393.$Ubr"
        $Item.FixedText = "14393.$lcuUbr"
    }
    elseif ($null -ne $FoundVersion) {
        $Item.Found = "$FoundVersion"
        $ok         = ($FoundVersion -ge $Item.Fixed)
    }
    elseif ($Item.KB -eq $AltecPatch.Net2016LcuKB) {
        # Server 2016: this .NET line is serviced by the OS cumulative update, so the OS build is the proof
        $Item.Found = "no $($Item.Fixed.Major).$($Item.Fixed.Minor) files; OS build 14393.$Ubr"
        $ok         = ($Ubr -ge $lcuUbr)
    }
    else {
        $Item.Found = "no $($Item.Fixed.Major).$($Item.Fixed.Minor) files found"
    }

    if     ($ok -eq $true)                           { $Item.State = 'OK' }
    elseif ($ok -eq $false -and -not $Item.KBListed) { $Item.State = 'MISSING' }
    elseif ($ok -eq $false -and $RebootPending)      { $Item.State = 'NEEDS_REBOOT' }
    elseif ($ok -eq $false)                          { $Item.State = 'REVIEW' }
    elseif ($Item.KBListed)                          { $Item.State = 'OK (KB only)' }
    else                                             { $Item.State = 'MISSING' }
    return $Item
}

function Resolve-AltecNetStatus {
    # Overall result from the item states. No system access.
    param([string[]]$States, [bool]$RebootPending)
    if (-not $States -or $States.Count -eq 0) { return 'OUT_OF_SCOPE' }
    if ($States -contains 'MISSING')          { return 'NOT_PATCHED' }
    if ($States -contains 'REVIEW')           { return 'REVIEW' }
    if (($States -contains 'NEEDS_REBOOT') -or $RebootPending) { return 'REBOOT_REQUIRED' }
    return 'PATCHED'
}

function Get-AltecMaxFrameworkFileVersion {
    # Highest file version among .NET Framework binaries on one servicing line:
    # same major.minor as $Line, and build 50727 for the 2.0/3.5 line.
    param([version]$Line, [string[]]$Folders, [string[]]$GacFolders)
    $files = New-Object System.Collections.Generic.List[object]
    foreach ($d in $Folders) {
        if ($d -and (Test-Path -LiteralPath $d)) {
            foreach ($f in @(Get-ChildItem -LiteralPath $d -File -ErrorAction SilentlyContinue)) { $files.Add($f) }
        }
    }
    foreach ($d in $GacFolders) {
        if ($d -and (Test-Path -LiteralPath $d)) {
            foreach ($f in @(Get-ChildItem -LiteralPath $d -File -Recurse -ErrorAction SilentlyContinue)) { $files.Add($f) }
        }
    }
    $gacRoot = "$env:windir\Microsoft.NET\assembly\"
    $best    = $null
    foreach ($f in $files) {
        if ($f.Extension -ne '.dll' -and $f.Extension -ne '.exe') { continue }
        try { $vi = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($f.FullName) } catch { continue }
        if ($vi.FileMajorPart -ne $Line.Major -or $vi.FileMinorPart -ne $Line.Minor) { continue }
        if ($Line.Major -eq 2 -and $vi.FileBuildPart -ne 50727) { continue }
        # The GAC also holds other products' assemblies (Exchange, SQL...); count only .NET Framework's own
        if ($f.FullName.StartsWith($gacRoot, [StringComparison]::OrdinalIgnoreCase) -and $vi.ProductName -notlike '*.NET Framework*') { continue }
        $v = New-Object System.Version $vi.FileMajorPart, $vi.FileMinorPart, $vi.FileBuildPart, $vi.FilePrivatePart
        if ($null -eq $best -or $v -gt $best) { $best = $v }
    }
    return $best
}

function Get-AltecNemesIISIndicator {
    # Rapid7 (December 9, 2026) saw attackers write stolen machine keys to %windir%\Temp\o_*.txt.
    # A hit is a reason to investigate, not proof. No hit does not mean the server is clean.
    $temp = Join-Path $env:windir 'Temp'
    return @(Get-ChildItem -Path $temp -Filter 'o_*.txt' -File -ErrorAction SilentlyContinue)
}

function Get-AltecNetStatus {
    # Runs the whole NemesIIS check. Read-only.
    param($Facts)
    $plan = @()
    if ($Facts.IsServer) { $plan = @(Get-AltecNetPlan -Build $Facts.Build -Net4Line $Facts.Net4Line -Has35 $Facts.Has35) }

    $fw        = "$env:windir\Microsoft.NET"
    $v4Folders = @("$fw\Framework64\v4.0.30319", "$fw\Framework64\v4.0.30319\WPF", "$fw\Framework\v4.0.30319", "$fw\Framework\v4.0.30319\WPF")
    $v4Gac     = @("$fw\assembly\GAC_64", "$fw\assembly\GAC_32", "$fw\assembly\GAC_MSIL")
    $v2Folders = @("$fw\Framework64\v2.0.50727", "$fw\Framework\v2.0.50727")

    foreach ($item in $plan) {
        $item.KBListed = Test-AltecKBListed $item.KB
        $found = $null
        if     ($item.Kind -eq 'v4') { $found = Get-AltecMaxFrameworkFileVersion -Line $item.Fixed -Folders $v4Folders -GacFolders $v4Gac }
        elseif ($item.Kind -eq 'v2') { $found = Get-AltecMaxFrameworkFileVersion -Line $item.Fixed -Folders $v2Folders -GacFolders @() }
        $null = Resolve-AltecNetItemState -Item $item -FoundVersion $found -Ubr $Facts.Ubr -RebootPending $Facts.RebootPending
    }

    $states = @($plan | ForEach-Object { $_.State })
    $netText = ".NET $($Facts.Net4Line)"
    if ($Facts.Has35) { $netText += ' + 3.5' }

    return [pscustomobject]@{
        Status     = (Resolve-AltecNetStatus -States $states -RebootPending $Facts.RebootPending)
        Checks     = $plan
        NetText    = $netText
        Indicators = @(Get-AltecNemesIISIndicator)
    }
}

function Get-AltecNetLine {
    param($Facts, $Net)
    $format = 'RESULT: {0} | Host: {1} | NemesIIS CVE-2026-142748 | {2} ({3}.{4}) | {5} | reboot pending: {6} | last boot {7:yyyy-MM-dd HH:mm}'
    return ($format -f $Net.Status, $env:COMPUTERNAME, $Facts.OsName, $Facts.Build, $Facts.Ubr, $Net.NetText, (Get-AltecRebootText $Facts), $Facts.LastBoot)
}

function Show-AltecNetStatus {
    param($Net)
    if ($Net.Status -eq 'OUT_OF_SCOPE') {
        Write-Output 'This check covers Windows Server 2016, 2019, 2022 and 2025.'
    }
    if ($Net.Checks.Count -gt 0) {
        $Net.Checks |
            Format-Table Component, KB, State,
                @{ n = 'Found';     e = { $_.Found } },
                @{ n = 'Fixed in';  e = { $_.FixedText } },
                @{ n = 'KB listed'; e = { if ($_.KBListed) { 'yes' } else { 'no' } } } -AutoSize |
            Out-String -Width 250 | Write-Output
    }
    if ($Net.Indicators.Count -gt 0) {
        Write-Output "WARNING: $($Net.Indicators.Count) file(s) match the published NemesIIS attack pattern (%windir%\Temp\o_*.txt). Investigate before closing this out:"
        $Net.Indicators | Format-Table Name, Length, LastWriteTime -AutoSize | Out-String -Width 250 | Write-Output
    }
}

#endregion
