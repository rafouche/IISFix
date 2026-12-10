#region ASP.NET machine key rotation. Changes the server only when called with -Apply $true.

$AltecMarkerKey = 'SOFTWARE\Altec\IISFix'

function Get-AltecAppPoolAccount {
    # Application pools and the SID of the account each one runs as
    param($AppHost)
    $defType = 'ApplicationPoolIdentity'
    $defUser = ''
    $def = $AppHost.SelectSingleNode('//applicationPools/applicationPoolDefaults/processModel')
    if ($null -ne $def) {
        if ($def.GetAttribute('identityType')) { $defType = $def.GetAttribute('identityType') }
        $defUser = $def.GetAttribute('userName')
    }
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($p in $AppHost.SelectNodes('//applicationPools/add')) {
        $name = $p.GetAttribute('name')
        $pm   = $p.SelectSingleNode('processModel')
        $type = $defType
        $user = $defUser
        if ($null -ne $pm -and $pm.GetAttribute('identityType')) { $type = $pm.GetAttribute('identityType') }
        if ($null -ne $pm -and $pm.GetAttribute('userName'))     { $user = $pm.GetAttribute('userName') }

        $sid  = ''
        $acct = ''
        if     ($type -eq 'LocalSystem')    { $sid = 'S-1-5-18' }
        elseif ($type -eq 'LocalService')   { $sid = 'S-1-5-19' }
        elseif ($type -eq 'NetworkService') { $sid = 'S-1-5-20' }
        elseif ($type -eq 'SpecificUser')   { $acct = $user }
        else                                { $acct = "IIS APPPOOL\$name" }
        if (-not $sid -and $acct) {
            try   { $sid = (New-Object System.Security.Principal.NTAccount $acct).Translate([System.Security.Principal.SecurityIdentifier]).Value }
            catch { $sid = '' }
        }
        $out.Add([pscustomobject]@{ Pool = $name; Identity = $type; Sid = $sid; KeysFound = ''; Cleared = '' })
    }
    return $out.ToArray()
}

function Invoke-AltecAutoGenValue {
    # Counts the AutoGenKey* values under one registry key. With -Delete $true, records them in $Backup and removes them.
    param($Root, [string]$SubKey, [bool]$Delete, $Backup, [string]$Source)
    $k = $Root.OpenSubKey($SubKey, $Delete)
    if ($null -eq $k) { return 0 }
    try {
        $names = @($k.GetValueNames() | Where-Object { $_ -like 'AutoGenKey*' })
        if ($Delete) {
            foreach ($v in $names) {
                if ($null -ne $Backup) {
                    $data = $k.GetValue($v)
                    if ($data -is [byte[]]) { $text = [Convert]::ToBase64String($data) } else { $text = [string]$data }
                    $Backup.Add([pscustomobject]@{ Source = $Source; SubKey = $SubKey; Name = $v; Kind = [string]$k.GetValueKind($v); Data = $text })
                }
                $k.DeleteValue($v)
            }
        }
        return $names.Count
    } finally {
        $k.Close()
    }
}

function Invoke-AltecAutoGenKey {
    # Counts, or with -Delete $true removes, the auto-generated machine keys stored for one account SID
    # (HKLM AutoGenKeys and the account's own profile, .NET 2.0 and 4.x, 32- and 64-bit).
    # With -Delete, an unloaded profile hive is loaded from disk so its stored key is not reused later.
    param([string]$Sid, [bool]$Delete, $Backup)
    $n        = 0
    $sysDir   = Get-AltecSystemDir
    $reg      = Join-Path $sysDir 'reg.exe'
    $versions = @('4.0.30319.0', '2.0.50727.0')

    foreach ($view in @('Registry64', 'Registry32')) {
        $hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', $view)
        foreach ($ver in $versions) {
            $n += Invoke-AltecAutoGenValue -Root $hklm -SubKey "SOFTWARE\Microsoft\ASP.NET\$ver\AutoGenKeys\$Sid" -Delete $Delete -Backup $Backup -Source "HKLM ($view)"
        }
    }

    $hku    = [Microsoft.Win32.RegistryKey]::OpenBaseKey('Users', 'Registry64')
    $root   = ''
    $loaded = ''
    $probe  = $hku.OpenSubKey($Sid)
    if ($null -ne $probe) {
        $probe.Close()
        $root = $Sid
    }
    elseif ($Delete) {
        $prof = Get-AltecRegValue "SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$Sid" 'ProfileImagePath'
        if ($prof) {
            $hive = Join-Path ([Environment]::ExpandEnvironmentVariables($prof)) 'NTUSER.DAT'
            if (Test-Path -LiteralPath $hive) {
                $tmp = 'AltecIISFix_' + ($Sid -replace '-', '_')
                $p = Start-Process -FilePath $reg -ArgumentList "load `"HKU\$tmp`" `"$hive`"" -Wait -PassThru -WindowStyle Hidden
                # Not loaded = the key stored in this profile was not removed. Say so instead of reporting success.
                if ($p.ExitCode -ne 0) { throw "could not load the profile registry of $Sid (reg load exit $($p.ExitCode)); its stored key was not removed" }
                $root = $tmp; $loaded = $tmp
            }
        }
    }

    if ($root) {
        try {
            foreach ($ver in $versions) {
                foreach ($sw in @('Software', 'Software\WOW6432Node')) {
                    $n += Invoke-AltecAutoGenValue -Root $hku -SubKey "$root\$sw\Microsoft\ASP.NET\$ver" -Delete $Delete -Backup $Backup -Source "HKU profile of $Sid"
                }
            }
        } finally {
            if ($loaded) {
                [GC]::Collect()
                [GC]::WaitForPendingFinalizers()
                $unloaded = $false
                foreach ($i in 1..3) {
                    $p = Start-Process -FilePath $reg -ArgumentList "unload `"HKU\$loaded`"" -Wait -PassThru -WindowStyle Hidden
                    if ($p.ExitCode -eq 0) { $unloaded = $true; break }
                    Start-Sleep -Seconds 2
                }
                # A hive left loaded keeps the profile locked, and the application pool would start with a temporary profile
                if (-not $unloaded) { throw "the profile registry of $Sid is still loaded as HKU\$loaded; run: reg unload HKU\$loaded" }
            }
        }
    }
    return $n
}

function New-AltecHexKey {
    param([int]$Bytes)
    $b   = New-Object byte[] $Bytes
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($b) } finally { $rng.Dispose() }
    return (-join ($b | ForEach-Object { $_.ToString('X2') }))
}

function Update-AltecMachineKeyDoc {
    # Rewrites every explicit machineKey in one parsed config file. Returns how many elements changed. No system access.
    #   Remove   validationKey / decryptionKey become AutoGenerate,IsolateApps
    #   Replace  new random keys; $KeyMap keeps files that shared a key sharing the new one
    param($Doc, [string]$KeyMode, [hashtable]$KeyMap)
    $changed = 0
    foreach ($mk in $Doc.SelectNodes("//*[local-name()='machineKey']")) {
        if ($mk.GetAttribute('configProtectionProvider')) { continue }
        $v    = $mk.GetAttribute('validationKey')
        $d    = $mk.GetAttribute('decryptionKey')
        $vSet = Test-AltecExplicitKey $v
        $dSet = Test-AltecExplicitKey $d
        if (-not ($vSet -or $dSet)) { continue }

        if ($KeyMode -eq 'Replace') {
            $tag = "$v|$d"
            if (-not $KeyMap.ContainsKey($tag)) {
                $alg    = $mk.GetAttribute('decryption')
                $dBytes = 32
                if     ($alg -match '^\s*3DES\s*$') { $dBytes = 24 }
                elseif ($alg -match '^\s*DES\s*$')  { $dBytes = 8 }
                $KeyMap[$tag] = @{ V = (New-AltecHexKey 64); D = (New-AltecHexKey $dBytes) }
            }
            if ($vSet) { $mk.SetAttribute('validationKey', $KeyMap[$tag].V) }
            if ($dSet) { $mk.SetAttribute('decryptionKey', $KeyMap[$tag].D) }
        } else {
            if ($vSet) { $mk.SetAttribute('validationKey', 'AutoGenerate,IsolateApps') }
            if ($dSet) { $mk.SetAttribute('decryptionKey', 'AutoGenerate,IsolateApps') }
        }
        $changed++
    }
    return $changed
}

function Invoke-AltecKeyRotation {
    # Reports, and with -Apply $true rotates, the ASP.NET machine keys on this server.
    # Status: DONE, ALREADY_DONE, REPORT_ONLY, KEYS_TO_REVIEW, BLOCKED, OUT_OF_SCOPE, FAILED
    param($Facts, [bool]$Apply, [string]$KeyMode, [bool]$Force, [string]$BackupRoot)
    $r = [pscustomobject]@{ Status = ''; Detail = ''; Gate = ''; KeyMode = $KeyMode; Items = @(); Pools = @(); Backup = ''; KeyCount = 0; PwdCount = 0 }

    if (-not $Facts.IsServer) {
        $r.Status = 'OUT_OF_SCOPE'; $r.Detail = 'not Windows Server'; return $r
    }
    if (-not (Get-Service -Name W3SVC -ErrorAction SilentlyContinue)) {
        $r.Status = 'OUT_OF_SCOPE'; $r.Detail = 'IIS is not installed; nothing to rotate'; return $r
    }
    if (Get-Service -Name SPTimerV4 -ErrorAction SilentlyContinue) {
        $r.Status = 'OUT_OF_SCOPE'; $r.Detail = 'SharePoint server: use the SharePoint machine key procedure, not this script'; return $r
    }
    if (Get-Service -Name MSExchangeServiceHost -ErrorAction SilentlyContinue) {
        $r.Status = 'OUT_OF_SCOPE'; $r.Detail = 'Exchange server: follow the Microsoft Exchange guidance, not this script'; return $r
    }

    # Gate: both fixes must be in effect. A key rotated while a hole is open can be stolen again.
    $os     = Get-AltecOsStatus -Facts $Facts -SkipExposure
    $net    = Get-AltecNetStatus -Facts $Facts
    $r.Gate = "IIS2Bleed fix: $($os.Status), NemesIIS fix: $($net.Status)"
    if (-not $os.Covered -and -not $Force) {
        $r.Status = 'OUT_OF_SCOPE'; $r.Detail = 'IIS2Bleed does not affect this Windows version; Force = true rotates anyway'; return $r
    }

    $appHost = Get-AltecAppHostConfig
    if ($null -eq $appHost) {
        $r.Status = 'OUT_OF_SCOPE'; $r.Detail = 'applicationHost.config not found; nothing to rotate'; return $r
    }
    $r.Items    = @(Get-AltecKeyInventory $appHost)
    $r.Pools    = @(Get-AltecAppPoolAccount $appHost)
    $r.KeyCount = @($r.Items | Where-Object { $_.Kind -eq 'explicit' }).Count
    $r.PwdCount = @($r.Items | Where-Object { $_.Kind -eq 'password' }).Count
    foreach ($pool in $r.Pools) {
        if (-not $pool.Sid) { $pool.KeysFound = 'account not found'; continue }
        try   { $pool.KeysFound = [string](Invoke-AltecAutoGenKey -Sid $pool.Sid -Delete $false -Backup $null) }
        catch { $pool.KeysFound = 'could not read' }
    }
    $explicitFiles = @($r.Items | Where-Object { $_.Kind -eq 'explicit' } | Select-Object -ExpandProperty File -Unique)

    $marker = Get-AltecRegValue $AltecMarkerKey 'KeysRotatedAt'
    if ($marker -and -not $Force) {
        $r.Status = 'ALREADY_DONE'; $r.Detail = "keys rotated $marker; Force = true rotates again"; return $r
    }
    $osReady  = ((-not $os.Covered) -or $os.Status -eq 'PATCHED')
    $netReady = ($net.Status -eq 'PATCHED' -or $net.Status -eq 'OUT_OF_SCOPE')
    if (-not ($osReady -and $netReady)) {
        $r.Status = 'BLOCKED'
        if ($Facts.RebootPending) { $r.Detail = 'a restart is pending; restart, run the checks, then rotate' }
        else                      { $r.Detail = 'both fixes must be in effect before keys are rotated; patch and restart first' }
        return $r
    }
    if (-not $Apply) {
        $found = 'explicit keys in {0} file(s), passwords in {1} connection string(s), {2} app pool(s); not rotated' -f $explicitFiles.Count, $r.PwdCount, $r.Pools.Count
        if ($r.KeyCount -gt 0 -or $r.PwdCount -gt 0) { $r.Status = 'KEYS_TO_REVIEW' } else { $r.Status = 'REPORT_ONLY' }
        $r.Detail = $found
        return $r
    }

    # ---- rotate ----
    $sysDir   = Get-AltecSystemDir
    $iisreset = Join-Path $sysDir 'iisreset.exe'
    $r.Backup = Join-Path $BackupRoot (Get-Date -Format 'yyyyMMdd-HHmmss')
    New-Item -ItemType Directory -Path $r.Backup -Force | Out-Null
    # Backups hold the old keys: Administrators and SYSTEM only
    $acl = "`"$($r.Backup)`" /inheritance:r /grant:r *S-1-5-32-544:(OI)(CI)F *S-1-5-18:(OI)(CI)F"
    $p = Start-Process -FilePath (Join-Path $sysDir 'icacls.exe') -ArgumentList $acl -Wait -PassThru -WindowStyle Hidden
    if ($p.ExitCode -ne 0) {
        # Without this the old keys would sit in a folder other accounts can read. Stop before anything is changed.
        $r.Status = 'FAILED'; $r.Detail = "could not restrict the backup folder (icacls exit $($p.ExitCode)); nothing was changed"; return $r
    }

    $keyMap    = @{}
    $regBackup = New-Object System.Collections.Generic.List[object]
    $stopped   = $false
    $problem   = ''
    try {
        foreach ($f in $explicitFiles) {
            Copy-Item -LiteralPath $f -Destination (Join-Path $r.Backup ($f -replace '[:\\/]', '_')) -Force
            $doc = Read-AltecXml $f
            $null = Update-AltecMachineKeyDoc -Doc $doc -KeyMode $KeyMode -KeyMap $keyMap
            $doc.Save($f)
            if ($KeyMode -eq 'Replace') { $how = 'replaced' } else { $how = 'now auto-generated' }
            foreach ($i in $r.Items) { if ($i.File -eq $f -and $i.Kind -eq 'explicit') { $i.Detail = "machineKey written into the file: $how" } }
        }

        $stopped = $true   # set before the call: a stop that fails half way must still be followed by a start
        $p = Start-Process -FilePath $iisreset -ArgumentList '/stop' -Wait -PassThru -WindowStyle Hidden
        if ($p.ExitCode -ne 0) { throw "iisreset /stop failed (exit $($p.ExitCode)); keys in web.config were changed, auto-generated keys were not cleared" }

        foreach ($pool in $r.Pools) {
            if (-not $pool.Sid) { $pool.Cleared = 'account not found'; $problem = 'one or more app pool accounts could not be resolved'; continue }
            try   { $null = Invoke-AltecAutoGenKey -Sid $pool.Sid -Delete $true -Backup $regBackup; $pool.Cleared = 'yes' }
            catch { $pool.Cleared = "FAILED: $($_.Exception.Message)"; $problem = 'could not clear every auto-generated key' }
        }
    } catch {
        $problem = $_.Exception.Message
    } finally {
        if ($regBackup.Count -gt 0) {
            try   { ConvertTo-Json -InputObject $regBackup.ToArray() -Depth 3 | Set-Content -LiteralPath (Join-Path $r.Backup 'AutoGenKeys.json') -Encoding ASCII }
            catch { $problem = "could not save the auto-generated key backup: $($_.Exception.Message)" }
        }
        if ($stopped) {
            $p = Start-Process -FilePath $iisreset -ArgumentList '/start' -Wait -PassThru -WindowStyle Hidden
            if ($p.ExitCode -ne 0) { $problem = "IIS did not start again (iisreset /start exit $($p.ExitCode)); start it by hand. $problem" }
        }
    }

    if ($problem) {
        $r.Status = 'FAILED'; $r.Detail = $problem
        return $r
    }
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
    $key  = $base.CreateSubKey($AltecMarkerKey)
    $key.SetValue('KeysRotatedAt', (Get-Date -Format 'yyyy-MM-dd HH:mm'), [Microsoft.Win32.RegistryValueKind]::String)
    $key.SetValue('KeyMode', $KeyMode, [Microsoft.Win32.RegistryValueKind]::String)
    $key.SetValue('BackupFolder', $r.Backup, [Microsoft.Win32.RegistryValueKind]::String)
    $key.Close()
    $r.Status = 'DONE'
    $r.Detail = '{0} config file(s) changed ({1}), auto-generated keys cleared for {2} app pool(s); users must sign in again' -f $explicitFiles.Count, $KeyMode, $r.Pools.Count
    return $r
}

function Get-AltecRotationLine {
    param($Rotation)
    $gate = 'n/a'
    if ($Rotation.Gate) { $gate = $Rotation.Gate }
    return ('RESULT: {0} | Host: {1} | key rotation | {2} | key mode {3} | {4}' -f $Rotation.Status, $env:COMPUTERNAME, $gate, $Rotation.KeyMode, $Rotation.Detail)
}

function Show-AltecRotation {
    param($Rotation)
    $keyItems  = @($Rotation.Items | Where-Object { $_.Kind -ne 'password' })
    $passItems = @($Rotation.Items | Where-Object { $_.Kind -eq 'password' })
    if ($keyItems.Count -gt 0) {
        Write-Output 'Config files with machine keys:'
        $keyItems | Format-Table File, Detail -AutoSize | Out-String -Width 250 | Write-Output
    } elseif ($Rotation.Status -ne 'OUT_OF_SCOPE') {
        Write-Output 'Config files: no machineKey written into any IIS site or machine-wide web.config.'
    }
    if ($Rotation.Pools.Count -gt 0) {
        Write-Output 'Application pools (auto-generated keys):'
        $Rotation.Pools |
            Format-Table Pool, Identity, @{ n = 'Keys found'; e = { $_.KeysFound } }, @{ n = 'Cleared'; e = { $_.Cleared } } -AutoSize |
            Out-String -Width 250 | Write-Output
    }
    if ($passItems.Count -gt 0) {
        Write-Output 'Connection strings with passwords (not changed; change each password on the database side and in web.config together):'
        $passItems | Format-Table File, Detail -AutoSize | Out-String -Width 250 | Write-Output
    }
    if ($Rotation.Backup) { Write-Output "Backups of changed files and removed keys (Administrators and SYSTEM only): $($Rotation.Backup)" }
}

#endregion
