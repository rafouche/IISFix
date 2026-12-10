#region Altec common helpers (shared by every script in this repository; edit in src/lib, then run build/Build.ps1)

# One exit code per result, the same in every script, so a NinjaOne condition means the same thing everywhere.
$AltecExitCodes = @{
    PATCHED         = 0    # fix in effect
    DONE            = 0    # action finished, nothing left to do
    COMPLETE        = 0    # all steps finished
    ALREADY_DONE    = 0    # keys were rotated on an earlier run
    REPORT_ONLY     = 0    # nothing found that needs action; nothing changed
    NOT_PATCHED     = 1    # vulnerable: a fix is missing and was not installed on this run
    REBOOT_REQUIRED = 2    # fix installed, restart needed before it is in effect
    OUT_OF_SCOPE    = 3    # this script does not cover this machine
    ERROR           = 4    # the script could not run
    REVIEW          = 5    # a result needs a person
    KEYS_TO_REVIEW  = 6    # patched, but web.config holds a machineKey or passwords; nothing changed
    FAILED          = 7    # a change was attempted and failed
    BLOCKED         = 8    # key rotation refused: fix not in effect yet
}

function Resolve-AltecSetting {
    # Altec standard order: command-line parameter, then NinjaOne script variable (environment variable), then default
    param([string]$Name, $Value, [string]$Default = '')
    if ($null -ne $Value -and ([string]$Value).Trim() -ne '') { return ([string]$Value).Trim() }
    $fromEnv = [Environment]::GetEnvironmentVariable($Name)
    if (-not [string]::IsNullOrWhiteSpace($fromEnv)) { return $fromEnv.Trim() }
    return $Default
}

function ConvertTo-AltecBool {
    param($Value)
    return (([string]$Value).Trim() -match '^(1|true|yes|y|on)$')
}

function ConvertTo-AltecInt {
    param($Value, [int]$Default)
    $n = 0
    if ([int]::TryParse(([string]$Value).Trim(), [ref]$n)) { return $n }
    return $Default
}

function Write-AltecStatus {
    # Timestamped progress line, so a long download or install does not look hung in the NinjaOne activity log
    param([string]$Text)
    Write-Host ('[{0:HH:mm}] {1}' -f (Get-Date), $Text)
}

function Get-AltecRegValue {
    # Always the 64-bit registry view, so a 32-bit host reads the real keys
    param([string]$Path, [string]$Name)
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
    $key  = $base.OpenSubKey($Path)
    if ($null -eq $key) { return $null }
    try { return $key.GetValue($Name) } finally { $key.Close() }
}

function Test-AltecRegKey {
    param([string]$Path)
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
    $key  = $base.OpenSubKey($Path)
    if ($null -eq $key) { return $false }
    $key.Close()
    return $true
}

function Test-AltecKBListed {
    param([string]$KB)
    if ([string]::IsNullOrWhiteSpace($KB)) { return $false }
    $hit = Get-CimInstance -ClassName Win32_QuickFixEngineering -Filter "HotFixID='$KB'" -ErrorAction SilentlyContinue
    return [bool]$hit
}

function Get-AltecSystemDir {
    # A 32-bit host on 64-bit Windows must reach the real System32 through Sysnative
    if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { return (Join-Path $env:windir 'Sysnative') }
    return (Join-Path $env:windir 'System32')
}

function Test-AltecAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal $id
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-AltecRebootFlags {
    $flags = New-Object System.Collections.Generic.List[string]
    if (Test-AltecRegKey 'SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $flags.Add('servicing stack') }
    if (Test-AltecRegKey 'SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $flags.Add('Windows Update') }
    return $flags.ToArray()
}

function Get-AltecOsName {
    param([int]$Build, [bool]$IsServer)
    if (-not $IsServer) { return "not Windows Server (build $Build)" }
    $names = @{ 14393 = 'Server 2016'; 17763 = 'Server 2019'; 20348 = 'Server 2022'; 25398 = 'Server 23H2'; 26100 = 'Server 2025' }
    if ($names.ContainsKey($Build)) { return $names[$Build] }
    return "Windows Server build $Build"
}

function Get-AltecFacts {
    # Everything the checks need to know about this machine. Read-only.
    $cv      = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $build   = [int](Get-AltecRegValue $cv 'CurrentBuildNumber')
    $ubr     = [int](Get-AltecRegValue $cv 'UBR')
    $type    = [string](Get-AltecRegValue $cv 'InstallationType')   # Server, Server Core, Client
    $release = [int](Get-AltecRegValue 'SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' 'Release')
    $has35   = ((Get-AltecRegValue 'SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5' 'Install') -eq 1)

    if     ($release -ge 533320) { $net4 = '4.8.1' }
    elseif ($release -ge 528040) { $net4 = '4.8' }
    elseif ($release -ge 394802) { $net4 = '4.7.2' }     # the 4.6.2 - 4.7.2 servicing line
    else                         { $net4 = 'unknown' }

    $lastBoot = $null
    try   { $lastBoot = (Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime }
    catch { $lastBoot = $null }

    $flags    = @(Get-AltecRebootFlags)
    $isServer = ($type -like 'Server*')
    return [pscustomobject]@{
        Build         = $build
        Ubr           = $ubr
        InstallType   = $type
        IsServer      = $isServer
        OsName        = (Get-AltecOsName -Build $build -IsServer $isServer)
        Net4Release   = $release
        Net4Line      = $net4
        Has35         = $has35
        RebootFlags   = $flags
        RebootPending = ($flags.Count -gt 0)
        LastBoot      = $lastBoot
    }
}

function Get-AltecRebootText {
    param($Facts)
    if ($Facts.RebootFlags.Count -gt 0) { return ($Facts.RebootFlags -join ', ') }
    return 'no'
}

function Request-AltecReboot {
    # Schedules a restart with a warning to signed-in users. Returns the shutdown.exe exit code.
    param([int]$DelaySeconds, [string]$Reason)
    $shutdown = Join-Path (Get-AltecSystemDir) 'shutdown.exe'
    $p = Start-Process -FilePath $shutdown -ArgumentList "/r /t $DelaySeconds /d p:2:17 /c `"$Reason`"" -Wait -PassThru -WindowStyle Hidden
    return $p.ExitCode
}

function Set-AltecNinjaField {
    # Optional: writes the result to a NinjaOne device custom field (text). Does nothing when no field name is given.
    param([string]$Field, [string]$Text)
    if ([string]::IsNullOrWhiteSpace($Field)) { return }
    if ($Text.Length -gt 200) { $Text = $Text.Substring(0, 200) }
    if (-not (Get-Command -Name 'Ninja-Property-Set' -ErrorAction SilentlyContinue)) {
        Write-Output "Custom field '$Field' not written: Ninja-Property-Set is only available when the NinjaOne agent starts the script."
        return
    }
    try {
        Ninja-Property-Set $Field $Text | Out-Null
        Write-Output "NinjaOne custom field '$Field': $Text"
    } catch {
        Write-Output "Could not write NinjaOne custom field '$Field': $($_.Exception.Message)"
    }
}

function Complete-AltecRun {
    # Last call in every script: writes the custom field, then exits with the code for the status.
    param([string]$Status, [string]$FieldText, [string]$ResultField)
    Set-AltecNinjaField -Field $ResultField -Text $FieldText
    $code = 4
    if ($AltecExitCodes.ContainsKey($Status)) { $code = $AltecExitCodes[$Status] }
    exit $code
}

#endregion
