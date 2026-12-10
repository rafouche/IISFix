#region Update installer (download from the Microsoft Update Catalog, verify, install with wusa)

$AltecWusaHints = @{
    '80070422' = 'Windows Update service is disabled'
    '80240016' = 'another install is in progress; try again later'
    '800F0823' = 'needs a newer servicing stack'
    '80073712' = 'component store is damaged; run DISM /Online /Cleanup-Image /RestoreHealth'
    '800F081F' = 'source files missing; run DISM /Online /Cleanup-Image /RestoreHealth'
    '800F0922' = 'install failed during servicing; check CBS.log'
    '80070070' = 'disk full'
}

function Get-AltecPackageDecision {
    # Decides what to do with one package. No system access.
    #   Action: Skip (nothing to do), Install, Fail (needs a person). NeedReboot is set when a restart is pending for it.
    param($Package, [int]$Ubr, [string]$Net4Line, [bool]$KBListed, [bool]$HotpatchListed, [bool]$RebootPending, [int]$Build)
    $d = [pscustomobject]@{ Action = 'Install'; Text = ''; NeedReboot = $false }

    $skipUbr = 0
    if ($Package.MinUBR)    { $skipUbr = [int]$Package.MinUBR }
    if ($Package.SkipAtUBR) { $skipUbr = [int]$Package.SkipAtUBR }

    if ($skipUbr -gt 0 -and $Ubr -ge $skipUbr) {
        $d.Action = 'Skip'; $d.Text = "Already in (OS build $Build.$Ubr)"
    }
    elseif ($HotpatchListed) {
        $d.Action = 'Skip'; $d.Text = "Already in (hotpatch $($Package.HotpatchKB))"
    }
    elseif ($KBListed -and $Package.MinUBR) {
        if ($RebootPending) { $d.Action = 'Skip'; $d.Text = 'Already installed, reboot pending'; $d.NeedReboot = $true }
        else                { $d.Action = 'Fail'; $d.Text = 'Listed as installed, but the OS build is still below the fix and no reboot is pending; check by hand' }
    }
    elseif ($KBListed) {
        $d.Action = 'Skip'; $d.Text = 'Already installed'
    }
    elseif ($Package.Net -and $Net4Line -ne 'unknown' -and $Package.Net -ne $Net4Line) {
        $d.Action = 'Skip'; $d.Text = "Not needed (this server has .NET $Net4Line)"
    }
    elseif ($Package.NeedsUBR -and $Ubr -lt [int]$Package.NeedsUBR) {
        # Microsoft: the July 8, 2025 cumulative update (or later) must be in before this package installs
        $d.Action = 'Fail'
        $d.Text   = "OS build $Build.$Ubr is too old for this package; Microsoft requires $Build.$($Package.NeedsUBR) (July 2025) or later first. Update the server through NinjaOne patching, then run this again"
    }
    return $d
}

function ConvertTo-AltecWusaResult {
    # Turns a wusa.exe exit code into a result. No system access.
    param([int]$ExitCode, $Package)
    $r   = [pscustomobject]@{ Ok = $true; NeedReboot = $false; Text = '' }
    $hex = '{0:X8}' -f $ExitCode
    if     ($hex -eq '00000000') { $r.Text = 'Installed' }
    elseif ($hex -eq '00000BC2') { $r.Text = 'Installed, reboot required'; $r.NeedReboot = $true }     # 3010
    elseif ($hex -eq '00240006') { $r.Text = 'Already installed' }
    elseif ($hex -eq '80240017') {
        if     ($Package.Checkpoint) { $r.Text = 'Not needed (already part of this build)' }
        elseif ($Package.Net)        { $r.Text = "Not applicable (package is for .NET $($Package.Net))" }
        else {
            $r.Ok   = $false
            $r.Text = 'NOT APPLICABLE - unexpected here (unless a newer update is already in); see the wusa log'
        }
    }
    else {
        $r.Ok   = $false
        $r.Text = "FAILED 0x$hex"
        if ($AltecWusaHints.ContainsKey($hex)) { $r.Text += " - $($AltecWusaHints[$hex])" }
    }
    return $r
}

function Get-AltecUrlSha1 {
    # The SHA-1 the Microsoft Update Catalog puts at the end of the file name
    param([string]$Url)
    return [regex]::Match($Url, '_([0-9a-fA-F]{40})\.msu$').Groups[1].Value
}

function Test-AltecDownloadUrl {
    # Only HTTPS, only the Microsoft Update Catalog hosts, only a file name that carries its SHA-1
    param([string]$Url)
    $uri = $null
    if (-not [uri]::TryCreate($Url, [UriKind]::Absolute, [ref]$uri)) { return $false }
    if ($uri.Scheme -ne 'https') { return $false }
    if ($AltecPatch.AllowedHosts -notcontains $uri.Host) { return $false }
    return [bool](Get-AltecUrlSha1 $Url)
}

function Get-AltecFileLength {
    # Current size of a file another process is still writing, or -1 when it cannot be read.
    # Asked through an open handle: the size in the folder listing can lag behind while a file is being written.
    param([string]$File)
    $fs = $null
    try {
        $fs = [System.IO.File]::Open($File, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        return [long]$fs.Length
    } catch {
        return [long]-1
    } finally {
        if ($null -ne $fs) { $fs.Dispose() }
    }
}

function Save-AltecDownload {
    # Downloads with a progress line every 30 seconds. Throws when the download fails, or when no data
    # arrives for $StallSeconds (WebClient has no timeout of its own once a download has started).
    param([string]$Url, [string]$File, [string]$KB, [int]$SizeMB, [int]$StallSeconds = 600)
    $of = ''
    if ($SizeMB -gt 0) { $of = " of ~$SizeMB" }
    Write-AltecStatus "Downloading $KB"
    if (Test-Path -LiteralPath $File) { Remove-Item -LiteralPath $File -Force }
    $wc = New-Object System.Net.WebClient
    try {
        $task  = $wc.DownloadFileTaskAsync([uri]$Url, $File)
        $last  = Get-Date
        $moved = Get-Date      # last time the file grew
        $bytes = [long]0
        while (-not $task.IsCompleted) {
            Start-Sleep -Seconds 2
            $now = Get-AltecFileLength $File
            if ($now -lt 0 -or $now -ne $bytes) {
                # growing, or the size cannot be read (then the stall check is off rather than guessing)
                if ($now -ge 0) { $bytes = $now }
                $moved = Get-Date
            }
            elseif (((Get-Date) - $moved).TotalSeconds -ge $StallSeconds) {
                $wc.CancelAsync()
                throw "no data received for $StallSeconds seconds; download stopped"
            }
            if (((Get-Date) - $last).TotalSeconds -ge 30) {
                $last = Get-Date
                Write-AltecStatus ('  downloading {0}: {1}{2} MB' -f $KB, [math]::Round($bytes / 1MB), $of)
            }
        }
        if ($task.IsFaulted)  { throw $task.Exception.GetBaseException().Message }
        if ($task.IsCanceled) { throw 'the download was cancelled' }
    } finally {
        $wc.Dispose()
    }
}

function Test-AltecPackageSignature {
    # Returns '' when the file may be installed, otherwise the reason it is refused.
    # wusa.exe does its own signature validation; this is an extra check before the file is handed to it.
    param([string]$File)
    $sig = Get-AuthenticodeSignature -LiteralPath $File
    $status = [string]$sig.Status
    if ($status -eq 'Valid') {
        if ($sig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') { return "signed by someone other than Microsoft: $($sig.SignerCertificate.Subject)" }
        return ''
    }
    if ($status -eq 'HashMismatch' -or $status -eq 'NotTrusted') { return "signature check failed: $status" }
    # NotSigned / UnknownError: this PowerShell cannot read the signature of this package format. wusa still validates it.
    Write-AltecStatus "  note: signature could not be read here ($status); relying on the SHA-1 match and on wusa's own validation"
    return ''
}

function Invoke-AltecWusa {
    # Runs wusa and prints a line every 2 minutes until it finishes. Returns the exit code.
    param([string]$File, [string]$Log, [string]$KB, [string]$Expect)
    $wusa = Join-Path (Get-AltecSystemDir) 'wusa.exe'
    Write-AltecStatus "Installing $KB ($Expect). Windows shows no progress; a line appears here every 2 minutes."
    $proc  = Start-Process -FilePath $wusa -ArgumentList "`"$File`" /quiet /norestart /log:`"$Log`"" -PassThru
    $null  = $proc.Handle   # keeps ExitCode readable after the process ends (Windows PowerShell quirk)
    $start = Get-Date
    while (-not $proc.WaitForExit(120000)) {
        Write-AltecStatus ('  still installing {0} ({1:N0} min so far)' -f $KB, ((Get-Date) - $start).TotalMinutes)
    }
    $proc.WaitForExit()
    Write-AltecStatus ('{0}: wusa finished after {1:N0} min' -f $KB, ((Get-Date) - $start).TotalMinutes)
    return $proc.ExitCode
}

function Install-AltecUpdateSet {
    # Works through one package list in order.
    #   -Apply $false  reports what would be installed and changes nothing (status NOT_PATCHED when something is due)
    #   -Apply $true   downloads, verifies and installs
    # Status: DONE, REBOOT_REQUIRED, NOT_PATCHED (report only), FAILED, ERROR
    param([object[]]$Packages, $Facts, [bool]$Apply, [string]$WorkDir, [double]$NeedFreeGB)

    $out = [pscustomobject]@{ Status = ''; Detail = ''; Results = (New-Object System.Collections.Generic.List[object]); ServiceChanged = $false; LogDir = $WorkDir }
    $needReboot = $false
    $failed     = $false
    $review     = $false
    $reviewText = ''
    $pending    = 0
    $fatal      = ''
    $todo       = New-Object System.Collections.Generic.List[object]

    # ---- decide ----
    foreach ($pkg in $Packages) {
        $row = [pscustomobject]@{ KB = $pkg.KB; What = $pkg.What; Result = '' }
        $out.Results.Add($row)
        if (-not (Test-AltecDownloadUrl $pkg.Url)) {
            $row.Result = 'REFUSED: bad download address'
            $fatal = "$($pkg.KB): the download address is not an HTTPS Microsoft Update Catalog address with a SHA-1 in the file name"
            break
        }
        $decision = @{
            Package        = $pkg
            Ubr            = $Facts.Ubr
            Build          = $Facts.Build
            Net4Line       = $Facts.Net4Line
            KBListed       = (Test-AltecKBListed $pkg.KB)
            HotpatchListed = (Test-AltecKBListed $pkg.HotpatchKB)
            RebootPending  = $Facts.RebootPending
        }
        $d = Get-AltecPackageDecision @decision
        if ($d.NeedReboot) { $needReboot = $true }
        if ($d.Action -eq 'Skip') { $row.Result = $d.Text }
        elseif ($d.Action -eq 'Fail') { $row.Result = $d.Text; $review = $true; $reviewText = "$($pkg.KB): $($d.Text)"; break }
        else {
            $pending++
            if ($Apply) { $todo.Add([pscustomobject]@{ Package = $pkg; Row = $row }) }
            else        { $row.Result = 'Would install (not installed: report only)' }
        }
    }

    # ---- install ----
    if ($Apply -and -not $review -and -not $fatal -and $todo.Count -gt 0) {
        try {
            $free = (Get-CimInstance -ClassName Win32_LogicalDisk -Filter "DeviceID='$env:SystemDrive'" -ErrorAction Stop).FreeSpace
            if ($free -lt ($NeedFreeGB * 1GB)) {
                throw ('Only {0:N1} GB free on {1}; need {2:N0} GB.' -f ($free / 1GB), $env:SystemDrive, $NeedFreeGB)
            }
            New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null

            # The Windows Update service must be startable for wusa. If it is disabled, enable it for the install only.
            $svc = Get-CimInstance -ClassName Win32_Service -Filter "Name='wuauserv'" -ErrorAction Stop
            if ($svc.StartMode -eq 'Disabled') {
                Set-Service -Name wuauserv -StartupType Manual
                $out.ServiceChanged = $true
            }

            foreach ($item in $todo) {
                $pkg  = $item.Package
                $row  = $item.Row
                $file = Join-Path $WorkDir (($pkg.Url -split '/')[-1])
                $want = Get-AltecUrlSha1 $pkg.Url

                $got = ''
                foreach ($attempt in 1, 2) {
                    try {
                        Save-AltecDownload -Url $pkg.Url -File $file -KB $pkg.KB -SizeMB ([int]$pkg.SizeMB)
                        $got = (Get-FileHash -LiteralPath $file -Algorithm SHA1).Hash
                        if ($got -eq $want) { break }
                        $row.Result = "FAILED hash check (got $got)"
                    } catch {
                        $got = ''
                        $row.Result = "FAILED download: $($_.Exception.Message)"
                    }
                }
                if ($got -ne $want) {
                    Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue
                    $failed = $true
                    break
                }
                $row.Result = ''

                $refused = Test-AltecPackageSignature $file
                if ($refused) {
                    $row.Result = "REFUSED: $refused"
                    Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue
                    $failed = $true
                    break
                }

                if ($pkg.MinUBR) { $expect = 'OS cumulative update: 30-90 minutes' } else { $expect = 'usually a few minutes' }
                $exit = Invoke-AltecWusa -File $file -Log (Join-Path $WorkDir "$($pkg.KB).evtx") -KB $pkg.KB -Expect $expect
                $w    = ConvertTo-AltecWusaResult -ExitCode $exit -Package $pkg
                $row.Result = $w.Text
                if ($w.NeedReboot) { $needReboot = $true }
                Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue
                if (-not $w.Ok) { $failed = $true; break }   # later packages depend on earlier ones
                if ($w.NeedReboot -and $pkg.Checkpoint) {
                    # A checkpoint update must be in effect before the update that builds on it: restart, then run again
                    Write-AltecStatus "$($pkg.KB) is a checkpoint update and needs a restart before the next update can be installed."
                    break
                }
            }
        } catch {
            $fatal = $_.Exception.Message
        } finally {
            if ($out.ServiceChanged) {
                Stop-Service -Name wuauserv -Force -ErrorAction SilentlyContinue
                Set-Service  -Name wuauserv -StartupType Disabled -ErrorAction SilentlyContinue
            }
        }
    }

    if (@(Get-AltecRebootFlags).Count -gt 0) { $needReboot = $true }

    if ($fatal) {
        $out.Status = 'ERROR';           $out.Detail = $fatal
    } elseif ($failed) {
        $out.Status = 'FAILED';          $out.Detail = "see the package results; wusa logs are in $WorkDir"
    } elseif ($review) {
        $out.Status = 'REVIEW';          $out.Detail = $reviewText
    } elseif (-not $Apply -and $pending -gt 0) {
        $out.Status = 'NOT_PATCHED';     $out.Detail = "$pending update(s) due; nothing installed (report only)"
    } elseif ($needReboot) {
        $out.Status = 'REBOOT_REQUIRED'; $out.Detail = 'restart needed, then run the check'
    } else {
        $out.Status = 'DONE';            $out.Detail = 'nothing left to install'
    }
    return $out
}

function Show-AltecInstallResult {
    param($Install)
    if ($Install.Results.Count -gt 0) { $Install.Results | Format-Table KB, What, Result -AutoSize | Out-String -Width 250 | Write-Output }
    if ($Install.ServiceChanged)      { Write-Output 'Windows Update service was disabled: set to Manual for the install, disabled again afterwards.' }
}

#endregion
