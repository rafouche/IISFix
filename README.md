# IISFix

Altec scripts for the two December 2026 IIS vulnerabilities on Windows Server. Each script is stand-alone, runs from NinjaOne or a SYSTEM PowerShell prompt, and **changes nothing unless you tell it to**.

> **Status: version 1.1.0, not yet run on Windows.** Do not use on a client server until [First use](#first-use-required-once) has passed.
>
> **Tested (on Linux, PowerShell 7.6.5, 2026-12-10):** every script parses; the build reproduces the root scripts byte for byte; the self-test passes (260 checks, 0 failed); PSScriptAnalyzer 1.25.0 reports no Windows PowerShell 5.1 syntax, command or type problems; the download loop was run against a local test web server; every KB, fixed build, download address, SHA-1 and size was checked against Microsoft (see [What was verified](#what-was-verified-and-what-was-not)).
>
> **Not tested:** anything under Windows PowerShell 5.1 itself, and anything that touches Windows: registry reads, the .NET file-version scan, installed-update lookup, download through the Windows network stack, signature check, `wusa`, the Windows Update service change, `iisreset`, `icacls`, `reg load`, editing a live `web.config`, the restart, and the NinjaOne custom field. No update package was downloaded or installed.

| Name | CVE | What it is | What fixes it |
|---|---|---|---|
| NemesIIS | CVE-2026-142748 | ASP.NET / .NET Framework remote code execution through IIS. Exploited in the wild; on the CISA KEV list since December 9. | December 8, 2026 .NET Framework update (on Server 2016, the OS cumulative update as well) |
| IIS2Bleed | CVE-2026-145705 | HTTP.sys over-read on HTTP/2 and HTTP/3. Can leak `web.config`, including an explicit `machineKey` and connection-string passwords. | December 8, 2026 Windows cumulative update. The .NET update does **not** fix it. |

Based on [axoncs/IIS2heal](https://github.com/axoncs/IIS2heal) (MIT, see `LICENSE-IIS2heal.txt`), commit `9fb428f`.

## The scripts

| Script | What it does | Changes the server? |
|---|---|---|
| `Invoke-AltecIISFix.ps1` | All-in-one: runs every step below in order. Use this one for most work. | Only the actions named in `AllowedActions` |
| `Test-AltecNemesIISFix.ps1` | NemesIIS check: .NET Framework file versions against the fixed builds. Also flags files matching the published attack pattern. | No |
| `Test-AltecIIS2BleedFix.ps1` | IIS2Bleed check: OS build against the fixed build. Reports IIS, HTTP/2, HTTP/3, explicit machine keys and connection-string passwords (never the values). | No |
| `Install-AltecNemesIISFix.ps1` | Installs the .NET update this server needs. | Only with `Apply = true` |
| `Install-AltecIIS2BleedFix.ps1` | Installs the December cumulative update. | Only with `Apply = true` |
| `Invoke-AltecIISKeyRotation.ps1` | Reports machine keys and passwords in `web.config`. Rotates the keys. | Only with `Apply = true` |

Fixed builds:

| Windows Server | NemesIIS (.NET) | IIS2Bleed (OS build) |
|---|---|---|
| 2016 | KB5134786 (OS update, 14393.9782) and, with .NET 4.8, KB5137295 | Not on Microsoft's affected list |
| 2019 | KB5137289 (.NET 4.8) or KB5137290 (.NET 4.7.2) | 17763.9623, KB5134640 |
| 2022 | KB5137284 (.NET 4.8.1) or KB5137287 (.NET 4.8) | 20348.6016, KB5133464 |
| 2025 | KB5137282 (.NET 4.8.1) | 26100.34029, KB5134635 (hotpatch: KB5134633) |

A later cumulative update also passes, because it carries the fix.

Microsoft's prerequisites, which the install actions enforce:

| Windows Server | Must already be at | Otherwise |
|---|---|---|
| 2016 | 14393.8246 (July 8, 2025 update) before KB5134786 | Result `REVIEW`; nothing is installed. Update through NinjaOne patching first. |
| 2019 | 17763.7558 (July 8, 2025 update) before KB5134640 | Same |
| 2022 | 20348.3932 (July 8, 2025 update) before KB5133464 | Same |
| 2025 | 26100.1742 (checkpoint KB5043080) before KB5134635 | The script installs the checkpoint, then stops with `REBOOT_REQUIRED`. Restart and run it again for KB5134635. |

## Exit codes

The same in every script, so one NinjaOne condition works for all of them.

| Exit | Result | Meaning | Next step |
|---|---|---|---|
| 0 | `PATCHED`, `DONE`, `COMPLETE`, `ALREADY_DONE`, `REPORT_ONLY` | Nothing left to do | None |
| 1 | `NOT_PATCHED` | A fix is missing and nothing was installed | Allow the install |
| 2 | `REBOOT_REQUIRED` | Installed; a restart is needed | Restart, run again |
| 3 | `OUT_OF_SCOPE` | The script does not cover this machine | None |
| 4 | `ERROR` | The script could not run, or hit an error it did not expect | Read the output |
| 5 | `REVIEW` | A result needs a person (for example: KB listed as installed, files still old; or the server is too far behind for the December update) | Check by hand |
| 6 | `KEYS_TO_REVIEW` | Patched, but `web.config` holds a machineKey or passwords | Decide on rotation |
| 7 | `FAILED` | A download, install or rotation failed | Read the output and the wusa logs |
| 8 | `BLOCKED` | Key rotation refused: a fix is not in effect yet | Patch and restart first |

Every script prints exactly one `RESULT: <result> | Host: ...` line per run. Lines that start with `CHECK:` are the steps of an install or all-in-one run, not the result.

Exit 1 is also what PowerShell itself returns when a script cannot be read at all (for example a damaged paste). If a server shows exit 1 with no `RESULT:` line in the output, treat it as an error, not as `NOT_PATCHED`.

## Settings

Every setting resolves in the Altec order: **command-line parameter, then NinjaOne script variable, then default**. Values are text; use `true` / `false` for switches.

| Setting | Used by | Default | Meaning |
|---|---|---|---|
| `AllowedActions` | `Invoke-AltecIISFix` | empty (report only) | Comma-separated list of what the script may do: `InstallNetFix`, `InstallOsFix`, `Reboot`, `RotateKeys`. An unknown name stops the script. |
| `Apply` | `Install-*`, `Invoke-AltecIISKeyRotation` | `false` | `true` makes the change. Anything else reports only. |
| `RebootAfter` | `Install-*` | `false` | `true` schedules a restart when one is needed. |
| `RebootDelaySeconds` | all that restart | `300` | Warning time shown to signed-in users. Cancel with `shutdown /a`. |
| `KeyMode` | rotation, all-in-one | `Remove` | `Remove` sets keys to auto-generate. `Replace` writes new random keys. |
| `Force` | rotation, all-in-one | `false` | Rotate again, or rotate on Server 2016 / 23H2. |
| `MinFreeGB` | installs | per OS | Free space required on the system drive. |
| `WorkDir` | installs, all-in-one | `C:\ProgramData\Altec\IISFix` | Downloads, wusa logs, key backups. |
| `BackupDir` | rotation | `C:\ProgramData\Altec\IISFix\KeyBackup` | Key backups. |
| `ResultField` | all | empty (off) | NinjaOne device custom field (text) that receives a one-line summary. |

## First use (required once)

Prerequisite: one non-production Windows Server 2019 or 2022 with IIS, a snapshot of it, and a copy of this repository on it.

Follow [`tests/LAB-TEST.md`](tests/LAB-TEST.md) from top to bottom. It gives the exact commands and the `RESULT:` line to expect at each step:

1. Self-test under Windows PowerShell 5.1 (`powershell.exe`). Expected last line: `Self-test: 260 passed, 0 failed.`
2. Report-only run.
3. Install without restart.
4. Re-check after the restart.
5. Key rotation with `Remove`, then with `Replace`.
6. Rollback from the `KeyBackup` folder.

If any step shows a different result, stop and fix it before going further. When all steps pass, replace the status banner at the top of this file with the date and the server version the lab run was done on.

## Deploying from NinjaOne

Order of operations: **custom field first, then the script, then report-only across the fleet, then patch, then keys.** Never start with an install run.

### Prerequisites

- NinjaOne technician rights to add automations and device custom fields.
- Target servers: Windows Server 2016-2025, 64-bit, with outbound HTTPS to `catalog.s.download.windowsupdate.com` and `catalog.sf.dl.delivery.mp.microsoft.com`.
- Target servers already at the July 2025 update or later (see the prerequisite table under [The scripts](#the-scripts)). Older servers must be patched through NinjaOne patch management first.
- Free space on the system drive for the cumulative update: 6 GB on 2019, 5 GB on 2022, 10 GB on 2025.
- A maintenance window agreed with the client for the restart. Business hours are 8-5 M-F; do not restart a client server in that window without their OK.

### Steps

1. **Custom field (optional, recommended).** Administration > Devices > Global Custom Fields > Add (menu names may differ slightly in your NinjaOne version). Type: Text. Name it `iisFixStatus`. Set Automation access to Read/Write. Without Read/Write the script cannot fill it.
2. **Add the script.** Administration > Library > Automation > Add > New Script.
   - Name: `Altec - IIS Fix (December 2026)`. Language: PowerShell. OS: Windows. Architecture: 64-bit. Run as: System.
   - Paste the full content of `Invoke-AltecIISFix.ps1`.
   - Add script variables. The environment name NinjaOne shows for each one must match the setting name (case does not matter):

     | Variable | Type | Default |
     |---|---|---|
     | `allowedActions` | String/Text | empty |
     | `rebootDelaySeconds` | Integer | 300 |
     | `keyMode` | Drop-down: Remove, Replace | Remove |
     | `force` | Checkbox | unchecked |
     | `resultField` | String/Text | `iisFixStatus` |
3. **Report-only run.** Run the automation on the target servers with `allowedActions` empty. Nothing changes. Check the result line and the custom field for each server.
4. **Patch run.** Run again with `allowedActions` = `InstallNetFix,InstallOsFix`. Set the script timeout as long as NinjaOne allows; a cumulative update takes 30-90 minutes to install. Add `Reboot` only inside the agreed maintenance window.
5. **After the restart, run it again.** Repeat until the result is `COMPLETE` or `KEYS_TO_REVIEW`.
6. **Keys.** For each `KEYS_TO_REVIEW` server, decide with the senior engineer (see [Machine key rotation](#machine-key-rotation)). To rotate, run with `allowedActions` = `RotateKeys`.

The preferred way to install the updates across the fleet is still NinjaOne patch management (approve the December 2026 cumulative and .NET updates). Use the install actions here for servers that need the fix before their patch window, and use the check scripts either way to confirm the fix is really in effect.

### One-off run from a SYSTEM PowerShell prompt

Upload the `.ps1`, then pass settings on the command line:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Invoke-AltecIISFix.ps1 -AllowedActions "InstallNetFix,InstallOsFix"
```

`ResultField` does nothing here: the custom-field command only exists when the NinjaOne agent starts the script.

Run install actions from the server's own console, an RDP session, or NinjaOne. Do not run them through PowerShell remoting (`Enter-PSSession`, `Invoke-Command`): Windows does not allow `wusa` to install updates in a remote session, and the install fails with access denied.

### Verification

- `Test-AltecNemesIISFix.ps1` and `Test-AltecIIS2BleedFix.ps1` both return `PATCHED` (exit 0).
- `winver` or `Get-ComputerInfo` shows an OS build at or above the table above.
- The client's sites load and users can sign in.

## Machine key rotation

Patching closes the hole. It does not invalidate a key that already leaked. Rotate when:

- the server faced the internet while unpatched **and** `web.config` holds a `machineKey` or passwords, or
- attacker code ran on the server. Rotate everything, auto-generated keys included.

With `Apply = true` (or `RotateKeys` allowed), the rotation:

1. Refuses unless both fixes are in effect and no restart is pending.
2. Backs up each `web.config` it changes, and each auto-generated key it removes, to `KeyBackup\<date-time>`, readable by Administrators and SYSTEM only.
3. For keys written into `web.config`: `Remove` sets them to `AutoGenerate,IsolateApps`; `Replace` writes new random keys.
4. Stops IIS, deletes every application pool's auto-generated keys, starts IIS. IIS is down for a few seconds.
5. Records the rotation under `HKLM\SOFTWARE\Altec\IISFix`.

Side effects: everyone signed in to the sites is signed out, and data an application encrypted with the old key may become unreadable. Check with the application vendor first.

It never prints key or password values. It does not change connection-string passwords; change those in the database and in `web.config` together. It refuses to run on SharePoint and Exchange servers. Web farms need the same key on every node: set those by hand.

What the rotation reports but does not change, so these need a person:

- A `machineKey` section that is encrypted, or kept in another file (`configSource`). The table shows the file; the result does **not** become `KEYS_TO_REVIEW` for these alone.
- Connection strings that are encrypted or kept in another file. These count as passwords to review.
- `machine.config`. It is not scanned. A machine key is almost never set there; check by hand if the client's application vendor says otherwise.

If a step fails part-way, the result is `FAILED` and IIS is started again. Files already changed stay changed (their backups are in the `KeyBackup` folder), and the rotation is not recorded as done, so a second run with `Apply = true` finishes the job.

### Rollback

| What | How |
|---|---|
| A `web.config` the rotation changed | Copy the backup from `C:\ProgramData\Altec\IISFix\KeyBackup\<date-time>\` over the live file (the backup name is the full path with `:` and `\` replaced by `_`), then run `iisreset`. This puts the **old, possibly leaked** key back; use it only to recover an application, then fix the application and rotate again. |
| Auto-generated keys | `AutoGenKeys.json` in the same folder lists each removed registry value (location, name, type, data as Base64). Restore by hand with `reg add` only if an application cannot work without its old key. |
| A scheduled restart | `shutdown /a` before the timer runs out. |
| An installed update | `wusa /uninstall /kb:<number>` removes a .NET update. A cumulative update can be removed with `DISM /Online /Remove-Package`; do this only on Microsoft's or the senior engineer's advice, because it reopens the vulnerability. |
| The Windows Update service | The install sets it from Disabled to Manual and back by itself. Check with `Get-Service wuauserv` if an install was interrupted. |

Delete the `KeyBackup` folder once the applications are confirmed working. It holds the old keys.

## What this does not do

It does not remove an attacker who already got in. If Altec's security monitoring saw commands run through IIS on a server, or the NemesIIS check reports attack-pattern files, treat the server as compromised: isolate it, restore or rebuild, patch before it goes back on the network, then rotate keys and credentials.

## Changes from IIS2heal

- **No run-time script downloads.** The original wrapper fetched five scripts from GitHub `main` on every run and executed them as SYSTEM. Here every script carries its own code; the only downloads are Microsoft update packages.
- **Report only by default**, with a fixed list of allowed actions. The original installed on its first run.
- **No prompts.** The original asked questions in a console; these never wait for input.
- **NinjaOne instead of Datto RMM**: settings by parameter or script variable, results to a NinjaOne custom field instead of a Datto UDF.
- **One exit-code table** for all scripts. The original reused 1 and 2 for different meanings.
- Downloads are refused unless the address is HTTPS on a Microsoft Update Catalog host with a SHA-1 in the file name. The Microsoft signature is checked where PowerShell can read it. Download errors are reported instead of surfacing as a hash mismatch.
- Only the .NET package for the installed .NET version is downloaded. The original downloaded both and let one fail as "not applicable".
- The Server 2016 servicing stack update is skipped when the OS update is already in.
- Key rotation also requires the NemesIIS fix, refuses on Exchange, and backs up the auto-generated keys it deletes.
- The NemesIIS check flags files matching the attack pattern Rapid7 published (`%windir%\Temp\o_*.txt`).

## What was verified, and what was not

Checked on 2026-12-10 against Microsoft's own sources: the MSRC Security Update Guide (CVE records), `support.microsoft.com` KB articles, and the Microsoft Update Catalog.

| Item | State |
|---|---|
| Source scripts read line by line for unsafe behaviour | Done. Nothing hidden; the only network targets are GitHub raw (wrapper) and the two Microsoft catalog hosts. |
| CVE numbers, affected products, KB numbers per OS and .NET version | **Confirmed** (MSRC records for CVE-2026-142748 and CVE-2026-145705). Server 2016 and 23H2 are not listed for CVE-2026-145705. |
| Fixed .NET file versions | **Confirmed** (MSRC), with one correction: .NET 3.5 on Server 2022 with .NET 4.8 (KB5137287) is fixed at 2.0.50727.9192, not 9077. Version 1.0.0 would have passed a Server 2022 server whose .NET 3.5 was still unpatched. Fixed in 1.1.0. |
| Fixed OS builds 17763.9623, 20348.6016, 26100.34029, hotpatch KB5134633 (26100.33917) | **Confirmed** (MSRC and the KB articles). |
| Server 2016: OS build 14393.9782 = KB5134786; servicing stack update KB5134638 | **Confirmed** (KB5134786 and KB5134638 articles). The KB5134786 article adds a prerequisite the scripts did not know: the July 8, 2025 update (14393.8246) or later. Added in 1.1.0, with the matching prerequisites for 2019 and 2022. |
| Server 2025: checkpoint KB5043080 (26100.1742) before KB5134635 | **Confirmed** (KB5134635 article; the catalog lists both files under KB5134635). Whether KB5134635 can be installed before the restart that follows the checkpoint is not stated; 1.1.0 stops after the checkpoint and asks for a restart. |
| KB5139776 (2022) and KB5139772 (2019) never show as installed | **Partly confirmed.** Microsoft publishes them as parent articles and names KB5137287/KB5137284 and KB5137290/KB5137289 as the updates that install. Microsoft does not say in so many words that the parent number is absent from the installed list. The scripts do not depend on it either way: they never look for the parent numbers. Check in the lab run. |
| Download addresses | **Confirmed.** All 12 answer HTTP 200 (HEAD request) and match the address the Update Catalog gives for that KB. |
| SHA-1 values and sizes | **Confirmed** against the Update Catalog for all 12 packages. Sizes corrected in 1.1.0: KB5134786 is 1655 MB (was 1600), KB5134635 is 1983 MB (was 2500, which included the checkpoint). No package was downloaded, so no file was hashed here; each script checks the SHA-1 at install time. |
| Syntax | Parsed by PowerShell 7.6.5 with no errors. PSScriptAnalyzer 1.25.0 with the Windows PowerShell 5.1 compatibility rules: no findings. **Not yet parsed by Windows PowerShell 5.1 itself**: run the self-test. |
| Decision logic | Self-test passes under PowerShell 7.6.5 on Linux (260 checks). |
| Behaviour on Windows Server | **Not tested.** Do the lab run in `tests/LAB-TEST.md`. |

## Maintaining

Edit `src\` (templates) and `src\lib\` (shared code), never the scripts in the repository root. `src\lib\PatchData.ps1` is the only file to change when a KB, build or download address changes. Then:

```powershell
.\build\Build.ps1
.\tests\Test-AltecIISFixLogic.ps1
```

Scripts must stay ASCII only; the build stops on any other character. The self-test also fails if a root script does not match `src\`, so a forgotten rebuild is caught.

Optional, where PSScriptAnalyzer is installed (`Install-Module PSScriptAnalyzer`):

```powershell
Invoke-ScriptAnalyzer -Path .\src -Recurse -Settings .\tests\PSScriptAnalyzerSettings.psd1
```

Any `PSUseCompatible...` finding is a real problem: the script would not run on Windows PowerShell 5.1. These findings are left on purpose: `PSAvoidUsingWriteHost` (progress lines must not end up in a function's return value), `PSAvoidUsingBrokenHashAlgorithms` (SHA-1 is the hash the Update Catalog publishes), `PSUseSingularNouns`, `PSUseShouldProcessForStateChangingFunctions` (the flagged functions only work in memory, or are behind `Apply`), `PSAvoidUsingPositionalParameters`, and `PSUseDeclaredVarsMoreThanAssignments` for `$AltecPatch` (it is used by the other files).

## Version history

**1.1.0 (2026-12-10), first verification pass. Not yet run on Windows.**

- Check: .NET 3.5 on Server 2022 with .NET 4.8 is now compared with 2.0.50727.9192 (was 9077).
- Check: a site whose folder is on a drive that is not there no longer stops the `web.config` scan.
- Check: `machineKey` and `connectionStrings` sections kept in another file (`configSource`) are reported.
- Install: refuses with `REVIEW` when the server is below Microsoft's prerequisite build, instead of failing in `wusa`.
- Install: stops for a restart after the Server 2025 checkpoint update.
- Install: a download that receives no data for 10 minutes is stopped and reported, instead of hanging until the NinjaOne timeout.
- Rotation: stops before changing anything if the backup folder cannot be locked down.
- Rotation: IIS is started again even when `iisreset /stop` itself fails.
- Rotation: an application pool profile that cannot be loaded or unloaded is reported as a failure instead of "cleared".
- All scripts: an unexpected error ends with a `RESULT: ERROR` line and exit 4, not PowerShell's exit 1.
- Install and all-in-one scripts: step lines now start with `CHECK:`, so each run prints exactly one `RESULT:` line.
- `web.config` is read through a file stream, so folder names with `#` or `%` work.
- Patch data: sizes for every package, corrected sizes for KB5134786 and KB5134635.
- Self-test: runs on Linux and Windows; new checks for line endings, PowerShell 7-only syntax, root scripts matching `src\`, and the items above.

**1.0.0 (2026-12-10).** First version, written without a PowerShell host.
