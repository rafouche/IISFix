# IISFix

Altec scripts for the two December 2026 IIS vulnerabilities on Windows Server. Each script is stand-alone, runs from NinjaOne or a SYSTEM PowerShell prompt, and **changes nothing unless you tell it to**.

> **Status: not yet run on Windows.** Version 1.0.0 was written and syntax-checked without access to a Windows PowerShell host. Before using any script on a client server, do the two steps under [First use](#first-use-required-once). Do not skip them.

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

## Exit codes

The same in every script, so one NinjaOne condition works for all of them.

| Exit | Result | Meaning | Next step |
|---|---|---|---|
| 0 | `PATCHED`, `DONE`, `COMPLETE`, `ALREADY_DONE`, `REPORT_ONLY` | Nothing left to do | None |
| 1 | `NOT_PATCHED` | A fix is missing and nothing was installed | Allow the install |
| 2 | `REBOOT_REQUIRED` | Installed; a restart is needed | Restart, run again |
| 3 | `OUT_OF_SCOPE` | The script does not cover this machine | None |
| 4 | `ERROR` | The script could not run | Read the output |
| 5 | `REVIEW` | A result needs a person (for example: KB listed as installed, files still old) | Check by hand |
| 6 | `KEYS_TO_REVIEW` | Patched, but `web.config` holds a machineKey or passwords | Decide on rotation |
| 7 | `FAILED` | A download, install or rotation failed | Read the output and the wusa logs |
| 8 | `BLOCKED` | Key rotation refused: a fix is not in effect yet | Patch and restart first |

Every script ends its summary with one `RESULT: <result> | Host: ...` line.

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

Prerequisite: a Windows machine with Windows PowerShell 5.1 and a clone of this repository. Then one non-production Windows Server 2019 or 2022 with IIS.

1. **Self-test.** On any Windows machine:
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Test-AltecIISFixLogic.ps1
   ```
   Expected last line: `Self-test: <n> passed, 0 failed.` It parses every script with the real PowerShell parser and checks the decision logic. It changes nothing. If anything fails, stop and fix it before going further.
2. **Lab run.** On the test server, from an elevated prompt:
   ```powershell
   .\Invoke-AltecIISFix.ps1                                              # report only
   .\Invoke-AltecIISFix.ps1 -AllowedActions 'InstallNetFix,InstallOsFix' # patch, no restart
   ```
   Restart the server, run the report again, and confirm `RESULT: COMPLETE` or `KEYS_TO_REVIEW`. Then test `Invoke-AltecIISKeyRotation.ps1 -Apply true` on that test server and confirm the site still loads.

When both pass, remove the status banner at the top of this file.

## Deploying from NinjaOne

Order of operations: **custom field first, then the script, then report-only across the fleet, then patch, then keys.** Never start with an install run.

### Prerequisites

- NinjaOne technician rights to add automations and device custom fields.
- Target servers: Windows Server 2016-2025, 64-bit, with outbound HTTPS to `catalog.s.download.windowsupdate.com` and `catalog.sf.dl.delivery.mp.microsoft.com`.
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

| Item | State |
|---|---|
| Source scripts read line by line for unsafe behaviour | Done. Nothing hidden; the only network targets are GitHub raw (wrapper) and the two Microsoft catalog hosts. |
| CVE numbers, KB numbers, fixed .NET file versions, fixed OS builds for 2019/2022/2025 | Confirmed against independent write-ups (Rapid7, Stingrai) on 2026-12-10. |
| Server 2016 OS build 14393.9782, servicing stack KB5134638, Server 2025 checkpoint KB5043080, the KB5139776/KB5139772 note | Carried over from IIS2heal. Not independently confirmed. |
| Download addresses and their SHA-1 values | Carried over from IIS2heal. Not fetched: the build environment could not reach the Microsoft catalog. Each script checks the SHA-1 at install time. |
| Syntax | Checked with a third-party PowerShell grammar. Not yet parsed by PowerShell itself: run the self-test. |
| Behaviour on Windows Server | **Not tested.** Do the lab run. |

## Maintaining

Edit `src\` (templates) and `src\lib\` (shared code), never the scripts in the repository root. `src\lib\PatchData.ps1` is the only file to change when a KB, build or download address changes. Then:

```powershell
.\build\Build.ps1
.\tests\Test-AltecIISFixLogic.ps1
```

Scripts must stay ASCII only; the build stops on any other character.
