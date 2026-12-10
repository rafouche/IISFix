#Requires -Version 5.1
<#
.SYNOPSIS
    Altec check: is the December 8, 2026 .NET Framework fix for CVE-2026-142748 (NemesIIS) in effect on this server?

.DESCRIPTION
    Read-only. Covers Windows Server 2016, 2019, 2022 and 2025. Stand-alone: downloads nothing.

    Evidence, strongest first:
      1. .NET Framework file versions on disk, compared with the fixed builds Microsoft published.
         A later cumulative update also passes, because it carries the fix.
      2. Server 2016: OS build 14393.9782 or later (KB5134786). The .NET 3.5 and 4.6.2-4.7.2 fixes ship
         inside that OS cumulative update.
      3. The version-specific KB in the installed-updates list.
      4. Pending reboot. An installed update whose files are still old is not in effect yet.

    Do NOT look for KB5139776 (Server 2022) or KB5139772 (Server 2019). Microsoft publishes those as the
    parent articles; the updates that install are the version-specific KBs below, so the parent number is
    not expected in the installed-updates list:

      Server 2025   .NET 3.5 + 4.8.1   KB5137282
      Server 2022   .NET 3.5 + 4.8.1   KB5137284        .NET 3.5 + 4.8     KB5137287
      Server 2019   .NET 3.5 + 4.8     KB5137289        .NET 3.5 + 4.7.2   KB5137290
      Server 2016   .NET 4.8           KB5137295        .NET 3.5, 4.6.2-4.7.2 and the OS: KB5134786

    Also reports files that match the published attack pattern (%windir%\Temp\o_*.txt). A hit is a reason
    to investigate, not proof of compromise.

    Result            Exit  Meaning
    PATCHED           0     fixed files on disk, no reboot pending
    NOT_PATCHED       1     at least one installed .NET version is missing the fix
    REBOOT_REQUIRED   2     fix installed, restart needed before it is in effect
    OUT_OF_SCOPE      3     not Windows Server 2016-2025
    ERROR             4     the check could not finish
    REVIEW            5     KB listed as installed, no reboot pending, files still below the fixed build

.PARAMETER ResultField
    Optional. Name of a NinjaOne device custom field (text) that receives a one-line summary.
    NinjaOne script variable: resultField

.EXAMPLE
    .\Test-AltecNemesIISFix.ps1
.EXAMPLE
    .\Test-AltecNemesIISFix.ps1 -ResultField iisFixNemesiis

.NOTES
    Altec Solutions Group. Version 1.1.0, 2026-12-10.
    Based on axoncs/IIS2heal Verify-CVE-2026-142748.ps1 2.0 (MIT).
    Settings resolve in this order: command-line parameter, NinjaOne script variable, default.
    Windows PowerShell 5.1, 32- or 64-bit host. ASCII only.
#>
[CmdletBinding()]
param(
    [string]$ResultField
)

$ErrorActionPreference = 'Stop'
$ProgressPreference    = 'SilentlyContinue'

#include lib/Guard.ps1
#include lib/Common.ps1
#include lib/PatchData.ps1
#include lib/NetCheck.ps1

# ---------------- main ----------------
$cfg = @{
    ResultField = Resolve-AltecSetting -Name 'ResultField' -Value $ResultField -Default ''
}

$final     = 'ERROR'
$fieldText = ''
try {
    $facts = Get-AltecFacts
    $net   = Get-AltecNetStatus -Facts $facts
    $final = $net.Status

    Write-Output (Get-AltecNetLine $facts $net)
    Show-AltecNetStatus $net

    $kbText    = (@($net.Checks | ForEach-Object { "$($_.KB) $($_.State)" }) -join '; ')
    $fieldText = '{0} | {1} {2}.{3} | {4} | attack-pattern files: {5} | checked {6:yyyy-MM-dd HH:mm}' -f $final, $facts.OsName, $facts.Build, $facts.Ubr, $kbText, $net.Indicators.Count, (Get-Date)
} catch {
    $final     = 'ERROR'
    $fieldText = 'ERROR | {0} | checked {1:yyyy-MM-dd HH:mm}' -f $_.Exception.Message, (Get-Date)
    Write-Output "RESULT: ERROR | Host: $env:COMPUTERNAME | NemesIIS CVE-2026-142748 | $($_.Exception.Message)"
}

Complete-AltecRun -Status $final -FieldText $fieldText -ResultField $cfg.ResultField
