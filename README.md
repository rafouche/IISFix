# Altec IIS vulnerability check, December 2026

> **Status: version 3.0.0, not yet run on Windows.** The script is read-only, so the first run on a server is low risk, but spot-check its first few answers by hand (see "First run").

`Test-AltecIISFix.ps1` tells you whether a Windows Server still needs the December 2026 IIS updates. **It changes nothing.** It installs nothing, restarts nothing and edits no file. Install the updates with NinjaOne patch management.

## What it checks

| Flaw | Fixed by |
|---|---|
| CVE-2026-142748 (NemesIIS, .NET Framework) | December 8, 2026 .NET Framework update |
| CVE-2026-145705 (IIS2Bleed, HTTP.sys) | December 2026 Windows cumulative update |
| CVE-2026-105519 (IIS access bypass) | December 10, 2026 out-of-band Windows update |

The out-of-band Windows update is cumulative. It holds both Windows fixes, so it is the only Windows update to approve. The .NET Framework update is separate and is also needed.

## Updates to approve in NinjaOne

| Server | Windows update | .NET Framework update | Patched at OS build |
|---|---|---|---|
| 2016 | KB5143581 | KB5137295, only where .NET 4.8 is installed | 14393.9784 |
| 2019 | KB5143582 | KB5137289 (.NET 4.8) or KB5137290 (.NET 4.7.2) | 17763.9625 |
| 2022 | KB5143584 | KB5137287 (.NET 4.8) or KB5137284 (.NET 4.8.1) | 20348.6019 |
| 2025 | KB5143580 | KB5137282 | 26100.34034 |

Notes:

- A server only takes the .NET update that matches its .NET version. Approve both; Windows offers the right one.
- Server 2016 also needs servicing stack update KB5134638 first. Windows Update installs it automatically.
- A server that has not been patched since before July 2025 must be brought up to date first. Windows Update handles this, but it takes more than one pass.
- Every server needs a restart. It is not protected until the restart is done.

## Procedure

1. **Set up once.** In NinjaOne, create a device custom field `iisFixStatus` (Text, Device scope, script read/write). Add `Test-AltecIISFix.ps1` as a script: Windows, run as SYSTEM, no variables.
2. **Check.** Run the script on all Windows servers. Sort or filter devices on `iisFixStatus`.
3. **Patch.** Approve the KBs in the table above in NinjaOne patch management and apply them to the servers that show `NOT_PATCHED`.
4. **Restart** those servers after hours.
5. **Check again.** Run the script again. Every server should show `PATCHED`.

## Results

| Result | Exit code | What to do |
|---|---|---|
| `PATCHED` | 0 | Nothing. |
| `REBOOT_REQUIRED` | 2 | Restart the server, then run the check again. |
| `OUT_OF_SCOPE` | 3 | Not Server 2016, 2019, 2022 or 2025. Nothing to do. |
| `ERROR` | 4 | The script could not run. Read the last line of the output. |
| `REVIEW` | 5 | An update is listed as installed but the files or OS build are still old. Restart and run again; if it stays, check by hand. |
| `NOT_PATCHED` | 10 | An update is missing. The missing KB numbers are in the result. |

Example custom field value:

```
NOT_PATCHED | Server 2022 20348.5020 | NemesIIS: NOT_PATCHED | Windows: NOT_PATCHED | 2026-12-11 14:05 | missing: KB5137287, KB5143584; install with NinjaOne patching, then restart
```

## Machine keys and passwords

The output also lists web.config files that hold a `machineKey` or a connection-string password. It never prints the values. This list is information only and does not change the result.

It matters only for a server that was reachable from the internet while unpatched: IIS2Bleed can expose web.config. On those servers, replace the machine keys and change the listed passwords by hand after patching.

## First run

The script has not run on Windows yet. On the first two or three servers, compare its answer with the server:

```powershell
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
"$($cv.CurrentBuild).$($cv.UBR)"
Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 5 HotFixID, InstalledOn
```

The build must match the `Found` column of the Windows row, and the result must agree with the "Patched at OS build" column above. If they disagree, stop and report it.

To run it by hand at an elevated prompt:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Test-AltecIISFix.ps1; "exit=$LASTEXITCODE"
```

## Not covered

- SharePoint and Exchange servers are checked like any other server. Patch them through their normal process.
- A Server 2025 host on hotpatch counts as patched when hotpatch KB5143588 is listed.
- Windows 10 and 11 are not checked (`OUT_OF_SCOPE`).

## Maintaining

All KB numbers and fixed builds are in the "Patch data" block of the script. After any edit, run the self-test:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\SelfTest.ps1
```

Expected last line: `Self-test: 108 passed, 0 failed.` The script must stay ASCII only, with Windows line endings and no PowerShell 7-only syntax; the self-test checks all three, and that the script holds no command that could change a server.

## Version history

- **3.0.0 (2026-12-11):** Check only. Installing, restarting and key rotation were removed; patching is done with NinjaOne. Added CVE-2026-105519: the Windows check now needs the December 10 out-of-band update, and Server 2016 is included. Renamed from `Invoke-AltecIISFix.ps1`.
- **2.0.0, 1.1.0, 1.0.0:** Earlier versions that also installed the updates and rotated keys. In git history only.

Based on axoncs/IIS2heal (MIT, see `LICENSE-IIS2heal.txt`).
