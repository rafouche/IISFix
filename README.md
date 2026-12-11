# IISFix

One Altec script, `Invoke-AltecIISFix.ps1`, for the two December 2026 IIS vulnerabilities on Windows Server. Run it once to get a report in a NinjaOne custom field. Run it again with `Mode = Patch` on the servers that need it. **It changes nothing unless you pick a Mode that says so.**

> **Status: version 2.0.0, not yet run on Windows.** Do not use on a client server until the lab test in [`tests/LAB-TEST.md`](tests/LAB-TEST.md) has passed.
>
> **Tested (on Linux, PowerShell 7.6.5, 2026-12-11):** the script parses; the self-test passes (222 checks, 0 failed), including the full run logic for every Mode with the Windows parts replaced by stand-ins; PSScriptAnalyzer 1.25.0 reports no Windows PowerShell 5.1 syntax, command or type problems; the download loop was run against a local test web server; every KB, fixed build, download address, SHA-1 and size was checked against Microsoft.
>
> **Not tested:** anything under Windows PowerShell 5.1 itself, and anything that touches Windows: registry reads, the .NET file-version scan, installed-update lookup, the download through the Windows network stack, signature check, `wusa`, the Windows Update service change, `iisreset`, `icacls`, `reg load`, editing a live `web.config`, the restart, and the NinjaOne custom field. No update package was downloaded or installed.

| Name | CVE | What it is | What fixes it |
|---|---|---|---|
| NemesIIS | CVE-2026-142748 | ASP.NET / .NET Framework remote code execution through IIS. Exploited in the wild. | December 8, 2026 .NET Framework update (on Server 2016, the OS cumulative update as well) |
| IIS2Bleed | CVE-2026-145705 | HTTP.sys over-read on HTTP/2 and HTTP/3. Can leak `web.config`, including a `machineKey` and connection-string passwords. | December 8, 2026 Windows cumulative update. The .NET update does **not** fix it. |

## How it works

| Mode | What the script may do |
|---|---|
| `Report` (default) | Nothing. Checks both fixes and lists machine keys and passwords in `web.config` (never the values). |
| `Patch` | Installs the Microsoft updates the server is missing. No restart. |
| `PatchAndRestart` | The same, then schedules a restart with a warning to signed-in users, if one is needed. |
| `RotateKeys` | Rotates ASP.NET machine keys. Only does anything once both fixes are in effect. |

Any other Mode stops the script before anything runs. That is the whole list of things it can change.

Every run ends with one `RESULT:` line and writes a one-line summary to the custom field. The summary starts with the result, so you can filter on it.

| Result | Exit | Meaning | Next step |
|---|---|---|---|
| `COMPLETE` | 0 | Both fixes in effect, nothing left to deal with | None |
| `NOT_PATCHED` | 10 | A fix is missing | Run with `Mode = Patch` |
| `REBOOT_REQUIRED` | 2 | A restart is needed before anything else | Restart, run `Report` again |
| `KEYS_TO_REVIEW` | 6 | Patched, but `web.config` holds a machine key or passwords | See [Machine keys](#machine-keys) |
| `REVIEW` | 5 | Needs a person. Most often: the server is too far behind for the December update | Read the output |
| `FAILED` | 7 | An install or the rotation failed | Read the output and the logs in `C:\ProgramData\Altec\IISFix` |
| `ERROR` | 4 | The script could not run | Read the output |
| `OUT_OF_SCOPE` | 3 | Not Windows Server 2016, 2019, 2022 or 2025 | None |

Exit 1 is never used. It is what PowerShell returns when a script cannot start at all (for example a damaged paste), so exit 1 always means "the script is broken", never a result.

Example custom field value:

```
NOT_PATCHED | Server 2022 20348.5000 | NemesIIS: NOT_PATCHED | IIS2Bleed: NOT_PATCHED | keys: - | 2026-12-11 14:05 | a fix is missing; run again with Mode = Patch
```

## Procedure

Order of operations: **custom field, then the script, then Report on every server, then Patch, then restart, then keys.** Never start with a Patch run.

### Prerequisites

- NinjaOne technician rights to add automations and device custom fields.
- Target servers: Windows Server 2016, 2019, 2022 or 2025, 64-bit, with outbound HTTPS to `catalog.s.download.windowsupdate.com` and `catalog.sf.dl.delivery.mp.microsoft.com`.
- Free space on the system drive: 6 GB on 2016 and 2019, 5 GB on 2022, 10 GB on 2025.
- Servers already at the July 2025 update or later (see [What Patch installs](#what-patch-installs)). Older servers report `REVIEW`; bring them up to date through NinjaOne patch management first.
- A maintenance window agreed with the client for the restart. Business hours are 8-5 M-F; do not restart a client server in that window without their OK.

### Set up (once)

1. **Custom field.** Administration > Devices > Global Custom Fields > Add (menu names may differ slightly in your NinjaOne version). Type: Text. Name: `iisFixStatus`. Automation access: Read/Write. Without Read/Write the script cannot fill it.
2. **Script.** Administration > Library > Automation > Add > New Script.
   - Name: `Altec - IIS Fix (December 2026)`. Language: PowerShell. OS: Windows. Architecture: 64-bit. Run as: System.
   - Paste the full content of `Invoke-AltecIISFix.ps1`.
   - Add one script variable: name `mode`, type Drop-down, options `Report`, `Patch`, `PatchAndRestart`, `RotateKeys`, default `Report`.
   - Optional variables, only if you need them: `rebootDelaySeconds` (Integer, default 300), `keyMode` (Drop-down: `Remove`, `Replace`), `force` (Checkbox), `resultField` (Text, only to use a field other than `iisFixStatus`).

### Run

1. **Report.** Run the automation on every Windows server with `mode` = `Report`. Nothing changes.
2. **Read the result.** Add `iisFixStatus` as a column in the device list, or search devices where it contains `NOT_PATCHED`. That is the list to patch.
3. **Patch.** Run it on those servers with `mode` = `Patch`. Set the script timeout to at least 180 minutes; a cumulative update takes 30-90 minutes. Use `PatchAndRestart` only inside the agreed maintenance window.
4. **Restart** the servers that show `REBOOT_REQUIRED`, in the maintenance window.
5. **Report again.** Repeat until every server shows `COMPLETE` or `KEYS_TO_REVIEW`.
6. **Keys.** For each `KEYS_TO_REVIEW` server, see [Machine keys](#machine-keys).

The preferred way to install the updates across the fleet is still NinjaOne patch management (approve the December 2026 cumulative and .NET updates). Use `Patch` for servers that need the fix before their patch window. Use `Report` either way: it proves the fix is really in effect.

### One-off run from a SYSTEM or administrator prompt

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Invoke-AltecIISFix.ps1 -Mode Report
```

Settings resolve in the Altec order: command-line parameter, then NinjaOne script variable, then default. The custom field is only written when the NinjaOne agent starts the script.

Run `Patch` from the server's console, an RDP session, or NinjaOne. Not through PowerShell remoting (`Enter-PSSession`, `Invoke-Command`): Windows does not allow `wusa` to install updates in a remote session.

### Verification

- The result is `COMPLETE` (or `KEYS_TO_REVIEW`) after the restart.
- `winver` shows an OS build at or above the table below.
- The client's sites load and users can sign in.

## What Patch installs

Only Microsoft update packages, only from the Microsoft Update Catalog over HTTPS, each checked against the SHA-1 the catalog publishes before `wusa` installs it. Only the packages the server is missing are downloaded.

| Windows Server | NemesIIS (.NET) | IIS2Bleed (OS build) | Must already be at |
|---|---|---|---|
| 2016 | KB5134786 (OS update, 14393.9782; servicing stack KB5134638 first) and, with .NET 4.8, KB5137295 | Not affected | 14393.8246 (July 2025) |
| 2019 | KB5137289 (.NET 4.8) or KB5137290 (.NET 4.7.2) | 17763.9623, KB5134640 | 17763.7558 (July 2025) |
| 2022 | KB5137284 (.NET 4.8.1) or KB5137287 (.NET 4.8) | 20348.6016, KB5133464 | 20348.3932 (July 2025) |
| 2025 | KB5137282 (.NET 4.8.1) | 26100.34029, KB5134635 (hotpatch: KB5134633) | 26100.1742; if lower, the checkpoint KB5043080 is installed first and needs its own restart |

A later cumulative update also passes, because it carries the fix.

Rules the script follows:

- A server below the "must already be at" build gets `REVIEW` and nothing is installed.
- Nothing is installed while a restart is already pending. The result is `REBOOT_REQUIRED`: restart, then run it again.
- If the Windows Update service is disabled, it is set to Manual for the install and back to Disabled afterwards.
- A download that receives no data for 10 minutes is stopped and reported.

## Machine keys

Patching closes the hole. It does not invalidate a key that already leaked. Rotate when:

- the server faced the internet while unpatched **and** the result is `KEYS_TO_REVIEW`, or
- attacker code ran on the server.

Decide with the senior engineer, then run with `mode` = `RotateKeys`. It:

1. Refuses unless both fixes are in effect.
2. Backs up each `web.config` it changes, and each auto-generated key it removes, to `C:\ProgramData\Altec\IISFix\KeyBackup\<date-time>`, readable by Administrators and SYSTEM only.
3. For keys written into `web.config`: `keyMode` = `Remove` (default) sets them to auto-generate; `Replace` writes new random keys.
4. Stops IIS, deletes every application pool's auto-generated keys, starts IIS. IIS is down for a few seconds.
5. Records the rotation under `HKLM\SOFTWARE\Altec\IISFix`. After that the result is `COMPLETE`. `force` = checked rotates again.

Side effects: everyone signed in to the sites is signed out, and data an application encrypted with the old key may become unreadable. Check with the application vendor first.

What it does not do, so these need a person:

- **Connection-string passwords.** Listed, never changed. Change each one in the database and in `web.config` together.
- **A `machineKey` section that is encrypted or kept in another file.** Listed, counted in `KEYS_TO_REVIEW`, not changed.
- **`machine.config`.** Not scanned. A machine key is almost never set there.
- **SharePoint and Exchange servers.** Refused; they have their own procedures.
- **Web farms.** Every node needs the same key: set those by hand.
- **Server 2016.** Not affected by IIS2Bleed, so no rotation unless `force` is checked.

## Rollback

| What | How |
|---|---|
| A `web.config` the rotation changed | Copy the backup from `KeyBackup\<date-time>\` over the live file (the backup name is the full path with `:` and `\` replaced by `_`), then run `iisreset`. This puts the **old, possibly leaked** key back; use it only to recover an application, then fix the application and rotate again. |
| Auto-generated keys | `AutoGenKeys.json` in the same folder lists each removed registry value (where it was, name, type, data as Base64). Restore by hand only if an application cannot work without its old key. |
| A rotation that stopped part-way (`FAILED`) | IIS is started again by the script. Files already changed stay changed and are backed up. Run `RotateKeys` again to finish. |
| A scheduled restart | `shutdown /a` before the timer runs out. |
| An installed update | `wusa /uninstall /kb:<number>` removes a .NET update. A cumulative update can be removed with `DISM /Online /Remove-Package`; do this only on Microsoft's or the senior engineer's advice, because it reopens the vulnerability. |
| The Windows Update service | Check with `Get-Service wuauserv` if an install was interrupted; set it back to Disabled if that is how the client had it. |

Delete the `KeyBackup` folder once the applications are confirmed working. It holds the old keys.

## What this does not do

It does not remove an attacker who already got in. If Altec's security monitoring saw commands run through IIS on a server, or the report shows files matching the published attack pattern (`%windir%\Temp\o_*.txt`), treat the server as compromised: isolate it, restore or rebuild, patch before it goes back on the network, then rotate keys and credentials.

## What was verified

Checked on 2026-12-10 against the MSRC Security Update Guide, `support.microsoft.com` KB articles and the Microsoft Update Catalog.

| Item | State |
|---|---|
| CVE numbers, affected products, KB per OS and .NET version, fixed .NET file versions, fixed OS builds, hotpatch KB5134633 | Confirmed (MSRC) |
| Server 2016: 14393.9782 = KB5134786, servicing stack KB5134638; July 2025 prerequisite builds for 2016, 2019, 2022 | Confirmed (KB articles) |
| Server 2025: checkpoint KB5043080 (26100.1742) before KB5134635 | Confirmed (KB article and catalog). Whether KB5134635 installs before the restart that follows the checkpoint is not stated; the script stops for the restart. |
| All 12 download addresses, SHA-1 values and sizes | Confirmed (HTTP 200 on a HEAD request; match the catalog). No package was downloaded. |
| Syntax and decision logic | Parsed and self-tested under PowerShell 7.6.5 on Linux. PSScriptAnalyzer 5.1 compatibility rules: no findings. **Not yet parsed by Windows PowerShell 5.1.** |
| Behaviour on Windows Server | **Not tested.** Do the lab test. |

## Maintaining

Everything is in `Invoke-AltecIISFix.ps1`. When Microsoft changes a KB, build or download address, edit the `Patch data` block near the top and nothing else. Then run the self-test:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Test-AltecIISFixLogic.ps1
```

Expected last line: `Self-test: 222 passed, 0 failed.` The script must stay ASCII only, with Windows line endings and no PowerShell 7-only syntax; the self-test checks all three.

Based on [axoncs/IIS2heal](https://github.com/axoncs/IIS2heal) (MIT, see `LICENSE-IIS2heal.txt`), commit `9fb428f`. Unlike the original, this script downloads no scripts at run time, is report-only by default, and never prompts.

## Version history

**2.0.0 (2026-12-11). One script. Not yet run on Windows.**

- The six scripts, `src\` and the build step are gone. `Invoke-AltecIISFix.ps1` is the only script and is edited directly.
- `Mode` (Report, Patch, PatchAndRestart, RotateKeys) replaces `AllowedActions`, `Apply` and `RebootAfter`. The things the script can do are the same four as before.
- The custom field is written by default (`iisFixStatus`) and starts with the result.
- `NOT_PATCHED` is exit 10 (was 1), so PowerShell's own failure code can never look like a result.
- A patched server with an unrelated restart pending is `COMPLETE`, not `REBOOT_REQUIRED`.
- Nothing is installed while a restart is already pending.
- An encrypted or external `machineKey` section now counts towards `KEYS_TO_REVIEW`.
- `Replace` keeps a modifier such as `,IsolateApps` on the key.
- The key backup records the real registry location of profile keys.

**1.1.0 (2026-12-10).** First verification pass: facts checked against Microsoft, .NET 3.5 fixed version for Server 2022 corrected, prerequisite builds, review fixes.

**1.0.0 (2026-12-10).** First version, written without a PowerShell host.
