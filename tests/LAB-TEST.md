# Lab test for the Altec IIS fix scripts (version 1.1.0)

The scripts have never run on Windows. This is the first run. Do every step in order and compare each `RESULT:` line with the one shown. If a result is different, stop, save the transcript, and report it. Do not carry on to the next step.

Time needed: about 2 to 3 hours, most of it waiting for the cumulative update and the restart.

## What you need

- One **non-production** Windows Server 2019 or 2022 virtual machine with IIS, **not yet patched** with the December 8, 2026 updates, but at the July 2025 update or later:
  - Server 2019: OS build between 17763.7558 and 17763.9622
  - Server 2022: OS build between 20348.3932 and 20348.6015
- A snapshot (checkpoint) of the VM taken before you start. This is the rollback for the whole test.
- No pending restart on the server before you start.
- Outbound HTTPS from the server to `catalog.s.download.windowsupdate.com`.
- At least 6 GB free on C: (2019) or 5 GB (2022).
- A copy of this repository on the server, for example `C:\Lab\IISFix`.
- A console or RDP session, signed in as a local administrator. **Not** `Enter-PSSession` or `Invoke-Command` (Windows refuses `wusa` installs in a remote session) and **not** the PowerShell ISE.

Not on a client server. Not through NinjaOne. That comes after this passes.

## Conventions

- Open **Windows PowerShell** (not PowerShell 7) with **Run as administrator**.
- Every script is started with `powershell.exe -File`, the same way NinjaOne starts it, and the exit code is printed straight after. Compare both the `RESULT:` line and the exit code.
- Each run prints exactly **one** line that starts with `RESULT:`. The install scripts and the all-in-one script also print `CHECK:` lines for their steps; those are progress, not the result. If a run prints two `RESULT:` lines, or none, report it.
- `LAB01` in the expected lines stands for your server name. `<...>` marks a part that differs per server. Dates and times will differ.

## Step 0. Prepare

```powershell
Set-Location C:\Lab\IISFix
Start-Transcript -Path C:\Lab\IISFix-labtest.txt -Append

# Record where the server starts
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
"{0}.{1}" -f $cv.CurrentBuildNumber, $cv.UBR
(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full').Release
Get-Service W3SVC, wuauserv | Format-Table Name, Status, StartType
```

Write down the OS build, the .NET release number (528040 or higher = 4.8, 533320 or higher = 4.8.1, lower = 4.7.2) and the start type of `wuauserv`.

Add ASP.NET and a test application that has a machine key and a password in its `web.config`. These are throw-away lab values.

```powershell
Install-WindowsFeature Web-Server, Web-Asp-Net45 | Format-Table Success, RestartNeeded, ExitCode

New-Item -ItemType Directory -Path C:\inetpub\labkeys -Force | Out-Null
@'
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <connectionStrings>
    <add name="LabDb" connectionString="Server=lab;Database=lab;User Id=lab;Password=LabOnly-NotARealPassword" />
  </connectionStrings>
  <system.web>
    <machineKey validationKey="0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF" decryptionKey="0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF" validation="HMACSHA256" decryption="AES" />
  </system.web>
</configuration>
'@ | Set-Content -Path C:\inetpub\labkeys\web.config -Encoding UTF8

@'
<%@ Page Language="C#" %>
<html><body><form runat="server">LABKEYS OK <%= DateTime.Now.ToString("HH:mm:ss") %></form></body></html>
'@ | Set-Content -Path C:\inetpub\labkeys\default.aspx -Encoding UTF8

& "$env:windir\System32\inetsrv\appcmd.exe" add app /site.name:"Default Web Site" /path:/labkeys /physicalPath:C:\inetpub\labkeys

# A second page that uses an auto-generated key (no machineKey in its web.config)
New-Item -ItemType Directory -Path C:\inetpub\labauto -Force | Out-Null
Copy-Item C:\inetpub\labkeys\default.aspx C:\inetpub\labauto\default.aspx
& "$env:windir\System32\inetsrv\appcmd.exe" add app /site.name:"Default Web Site" /path:/labauto /physicalPath:C:\inetpub\labauto

(Invoke-WebRequest http://localhost/labkeys/default.aspx -UseBasicParsing).Content
(Invoke-WebRequest http://localhost/labauto/default.aspx -UseBasicParsing).Content
Copy-Item C:\inetpub\labkeys\web.config C:\Lab\labkeys-web.config.original
```

Expected: `Success` is `True`; both page requests print a line containing `LABKEYS OK`. If `RestartNeeded` is `Yes`, restart now and start again from `Start-Transcript`.

## Step 1. Self-test under Windows PowerShell 5.1

```powershell
$PSVersionTable.PSVersion.ToString()
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Test-AltecIISFixLogic.ps1; "exit=$LASTEXITCODE"
```

Expected:

```
5.1.<build>.<revision>
Self-test: 260 passed, 0 failed.
exit=0
```

Any line starting with `FAIL`, or any red error text, is a failure. This is the first time the scripts are parsed by the PowerShell version they are written for, so a failure here is the most likely one in this whole test. Stop and report it.

## Step 2. Report only (changes nothing)

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Test-AltecNemesIISFix.ps1; "exit=$LASTEXITCODE"
```

Expected (first line of output, then the exit code):

```
RESULT: NOT_PATCHED | Host: LAB01 | NemesIIS CVE-2026-142748 | Server 2022 (20348.<ubr>) | .NET 4.8 | reboot pending: no | last boot <date time>
exit=1
```

The table under it shows one row per .NET version with `State` = `MISSING`, a `Found` version lower than `Fixed in`, and `KB listed` = `no`. Check `Found` against a file by hand:

```powershell
(Get-Item "$env:windir\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll").VersionInfo.FileVersion
```

`Found` must be this version or a little higher (it is the highest version among all .NET files), and the first two numbers must match (`4.8` or `4.7`).

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Test-AltecIIS2BleedFix.ps1; "exit=$LASTEXITCODE"
```

Expected:

```
RESULT: NOT_PATCHED | Host: LAB01 | IIS2Bleed CVE-2026-145705 | Server 2022 (20348.<ubr>) | reboot pending: no | last boot <date time>
exit=1
```

Followed by a table row with `State` = `MISSING`, then:

```
Exposure: IIS installed: yes | HTTP/2 over TLS: on (default) | HTTP/2 cleartext: not set | HTTP/3: not set
machineKey settings found (rotate after patching if this server was reachable from the internet while unpatched):
```

with a row for `C:\inetpub\labkeys\web.config`, and a second list, `Connection strings with passwords`, with a row saying `connection string 'LabDb' contains a password`. **The key and the password themselves must not appear anywhere in the output.** Search the transcript for `LabOnly` and `0123456789ABCDEF` at the end (Step 9).

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Invoke-AltecIISFix.ps1; "exit=$LASTEXITCODE"
```

Expected last lines (after two `CHECK: NOT_PATCHED | ...` lines and their tables):

```
RESULT: NOT_PATCHED | Host: LAB01 | NemesIIS: NOT_PATCHED | IIS2Bleed: NOT_PATCHED | keys: - | a fix is missing; add to AllowedActions to install: InstallNetFix, InstallOsFix
exit=1
```

The first line of the output must say `Mode: REPORT ONLY (no actions allowed)`.

Rotation must refuse while the server is unpatched, even when told to apply:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Invoke-AltecIISKeyRotation.ps1 -Apply true; "exit=$LASTEXITCODE"
```

Expected:

```
RESULT: BLOCKED | Host: LAB01 | key rotation | IIS2Bleed fix: NOT_PATCHED, NemesIIS fix: NOT_PATCHED | key mode Remove | both fixes must be in effect before keys are rotated; patch and restart first
exit=8
```

Two error paths, which also change nothing:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Invoke-AltecIISFix.ps1 -AllowedActions "InstallNetFix,Bogus"; "exit=$LASTEXITCODE"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Invoke-AltecIISFix.ps1 -WorkDir "Q:\nowhere"; "exit=$LASTEXITCODE"
```

Expected (use a drive letter that does not exist for the second one):

```
RESULT: ERROR | Host: LAB01 | NemesIIS: - | IIS2Bleed: - | keys: - | Unknown action 'Bogus' in AllowedActions. Allowed: InstallNetFix, InstallOsFix, Reboot, RotateKeys.
exit=4
RESULT: NOT_PATCHED | Host: LAB01 | NemesIIS: NOT_PATCHED | IIS2Bleed: NOT_PATCHED | keys: - | a fix is missing; add to AllowedActions to install: InstallNetFix, InstallOsFix
exit=1
```

(The second one is still report only, so the bad folder is never used. It must not print red error text.)

Confirm nothing changed:

```powershell
Test-Path C:\ProgramData\Altec\IISFix                     # False
Get-FileHash C:\inetpub\labkeys\web.config, C:\Lab\labkeys-web.config.original | Format-Table Hash   # two identical hashes
Test-Path HKLM:\SOFTWARE\Altec\IISFix                     # False
```

## Step 3. Install without restart

Check the settings order first (parameter beats script variable):

```powershell
$env:allowedActions = 'Bogus'
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Invoke-AltecIISFix.ps1; "exit=$LASTEXITCODE"
Remove-Item Env:\allowedActions
```

Expected: `RESULT: ERROR | ... | Unknown action 'Bogus' in AllowedActions. ...` and `exit=4`. This proves the NinjaOne script variable is read.

Now the install. It takes 30 to 90 minutes. A progress line appears every 30 seconds during a download and every 2 minutes during an install.

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Invoke-AltecIISFix.ps1 -AllowedActions "InstallNetFix,InstallOsFix"; "exit=$LASTEXITCODE"
```

Expected in the output, in this order:

- `Mode: allowed actions: InstallNetFix, InstallOsFix`
- `Downloading KB5137287` (2022 with .NET 4.8; `KB5137284` with 4.8.1; on 2019 `KB5137289` with 4.8 or `KB5137290` with 4.7.2). **Only one** .NET package is downloaded. The other is listed as `Not needed (this server has .NET <version>)`.
- A package table with `Installed` or `Installed, reboot required` for that KB.
- `Downloading KB5133464` (2022) or `KB5134640` (2019), progress lines, then `Installed, reboot required`.
- Possibly one line per package: `note: signature could not be read here (...)`. Report it if you see it, with the text in the brackets. It is not a failure.

Expected last lines:

```
RESULT: REBOOT_REQUIRED | Host: LAB01 | NemesIIS: fix REBOOT_REQUIRED | IIS2Bleed: fix REBOOT_REQUIRED | keys: - | restart the server, then run this again
exit=2
```

`NemesIIS:` may read `PATCHED` instead of `fix REBOOT_REQUIRED` when the .NET update did not need a restart. Both are correct.

The server must **not** restart by itself. Check:

```powershell
Get-ChildItem C:\ProgramData\Altec\IISFix -Recurse | Format-Table FullName, Length
Get-Service wuauserv | Format-Table Name, Status, StartType
shutdown /a
```

Expected: only `wusa` log files (named after the KB) under `NemesIIS` and `IIS2Bleed`, **no `.msu` files left**; `wuauserv` start type the same as you wrote down in Step 0; `shutdown /a` answers that no shutdown was in progress (error 1116).

Run the report once more **before** restarting. This is an observation step: it is not known yet how Windows lists an update that is installed but waiting for its restart.

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Invoke-AltecIISFix.ps1; "exit=$LASTEXITCODE"
```

Expected, one of these two. Write down which one you got:

```
RESULT: REBOOT_REQUIRED | Host: LAB01 | NemesIIS: REBOOT_REQUIRED | IIS2Bleed: REBOOT_REQUIRED | keys: - | restart the server, then run this again
exit=2
```

```
RESULT: NOT_PATCHED | Host: LAB01 | NemesIIS: <...> | IIS2Bleed: NOT_PATCHED | keys: - | restart the server, then run this again; not allowed on this run: InstallOsFix
exit=1
```

The second one means Windows does not list the cumulative update until after the restart, so the script cannot tell "installed, waiting for restart" from "missing". That is not a reason to stop the test, but it must be reported: an install run repeated before the restart would then download the update a second time.

## Step 4. Restart and re-check

```powershell
Stop-Transcript
Restart-Computer
```

Wait for the update to finish and sign in again. Open Windows PowerShell as administrator.

```powershell
Set-Location C:\Lab\IISFix
Start-Transcript -Path C:\Lab\IISFix-labtest.txt -Append
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Test-AltecNemesIISFix.ps1; "exit=$LASTEXITCODE"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Test-AltecIIS2BleedFix.ps1; "exit=$LASTEXITCODE"
```

Expected:

```
RESULT: PATCHED | Host: LAB01 | NemesIIS CVE-2026-142748 | Server 2022 (20348.6016) | .NET 4.8 | reboot pending: no | last boot <today>
exit=0
RESULT: PATCHED | Host: LAB01 | IIS2Bleed CVE-2026-145705 | Server 2022 (20348.6016) | reboot pending: no | last boot <today>
exit=0
```

Server 2019 shows `Server 2019 (17763.9623)`. Every table row has `State` = `OK` and `KB listed` = `yes`. If the result is `REBOOT_REQUIRED` with `reboot pending: Windows Update` or `servicing stack`, restart once more and repeat.

Note for the report: does `Get-HotFix -Id KB5139776` (2022) or `KB5139772` (2019) find anything? Expected: an error saying it cannot be found.

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Invoke-AltecIISFix.ps1; "exit=$LASTEXITCODE"
```

Expected last lines:

```
RESULT: KEYS_TO_REVIEW | Host: LAB01 | NemesIIS: PATCHED | IIS2Bleed: PATCHED | keys: not rotated | both fixes in effect; web.config holds 1 machineKey entr(ies) and 1 password(s). Allow RotateKeys if this server faced the internet while unpatched
exit=6
```

The install scripts must now find nothing to do:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Install-AltecNemesIISFix.ps1 -Apply true; "exit=$LASTEXITCODE"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Install-AltecIIS2BleedFix.ps1 -Apply true; "exit=$LASTEXITCODE"
```

Expected last lines (each run also prints a `CHECK: PATCHED | ...` line first):

```
RESULT: PATCHED | Host: LAB01 | NemesIIS fix CVE-2026-142748 | fix already in effect; nothing installed
exit=0
RESULT: PATCHED | Host: LAB01 | IIS2Bleed fix CVE-2026-145705 | fix already in effect; nothing installed
exit=0
```

## Step 5. Key rotation: report

Load both pages once so the application pool has made its auto-generated key:

```powershell
(Invoke-WebRequest http://localhost/labkeys/default.aspx -UseBasicParsing).Content
(Invoke-WebRequest http://localhost/labauto/default.aspx -UseBasicParsing).Content
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Invoke-AltecIISKeyRotation.ps1; "exit=$LASTEXITCODE"
```

Expected:

```
RESULT: KEYS_TO_REVIEW | Host: LAB01 | key rotation | IIS2Bleed fix: PATCHED, NemesIIS fix: PATCHED | key mode Remove | explicit keys in 1 file(s), passwords in 1 connection string(s), <n> app pool(s); not rotated
exit=6
```

Below it: `Config files with machine keys:` listing `C:\inetpub\labkeys\web.config`, an `Application pools` table with one row per pool (`Identity` = `ApplicationPoolIdentity` for `DefaultAppPool`; `Keys found` is a number, 1 or more for `DefaultAppPool`), and the connection-string list. Nothing is changed: `Test-Path HKLM:\SOFTWARE\Altec\IISFix` is still `False`.

## Step 6. Key rotation with Remove

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Invoke-AltecIISKeyRotation.ps1 -Apply true -KeyMode Remove; "exit=$LASTEXITCODE"
```

Expected:

```
RESULT: DONE | Host: LAB01 | key rotation | IIS2Bleed fix: PATCHED, NemesIIS fix: PATCHED | key mode Remove | 1 config file(s) changed (Remove), auto-generated keys cleared for <n> app pool(s); users must sign in again
exit=0
```

Below it, the `labkeys` row reads `machineKey written into the file: now auto-generated`, every pool has `Cleared` = `yes`, and a last line names the backup folder.

Check each claim:

```powershell
# 1. The file: both keys now say AutoGenerate,IsolateApps; the rest of the file is untouched
Select-String -Path C:\inetpub\labkeys\web.config -Pattern 'machineKey'
Compare-Object (Get-Content C:\Lab\labkeys-web.config.original) (Get-Content C:\inetpub\labkeys\web.config)

# 2. IIS is running again and both pages load
Get-Service W3SVC, WAS | Format-Table Name, Status
(Invoke-WebRequest http://localhost/labkeys/default.aspx -UseBasicParsing).Content
(Invoke-WebRequest http://localhost/labauto/default.aspx -UseBasicParsing).Content

# 3. The backup folder: the web.config copy, AutoGenKeys.json, readable by Administrators and SYSTEM only
$b = (Get-ItemProperty HKLM:\SOFTWARE\Altec\IISFix).BackupFolder; $b
Get-ChildItem $b | Format-Table Name, Length
(Get-Acl $b).Access | Format-Table IdentityReference, FileSystemRights, IsInherited
Get-FileHash (Join-Path $b 'C__inetpub_labkeys_web.config'), C:\Lab\labkeys-web.config.original | Format-Table Hash

# 4. The marker
Get-ItemProperty HKLM:\SOFTWARE\Altec\IISFix | Format-List KeysRotatedAt, KeyMode, BackupFolder

# 5. No registry hive left loaded by the script
reg query HKU | findstr /i AltecIISFix
```

Expected:

1. One `machineKey` line with `validationKey="AutoGenerate,IsolateApps" decryptionKey="AutoGenerate,IsolateApps"`. `Compare-Object` shows **only** the `machineKey` line (one `<=`, one `=>`).
2. Both services `Running`; both pages print `LABKEYS OK`.
3. Two files: `C__inetpub_labkeys_web.config` and `AutoGenKeys.json`. The access list has exactly two entries, `BUILTIN\Administrators` and `NT AUTHORITY\SYSTEM`, both `FullControl`, `IsInherited` = `False`. The two hashes are identical.
4. `KeyMode` = `Remove` and today's date.
5. No output.

A second run must not rotate again:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Invoke-AltecIISKeyRotation.ps1 -Apply true; "exit=$LASTEXITCODE"
```

Expected:

```
RESULT: ALREADY_DONE | Host: LAB01 | key rotation | IIS2Bleed fix: PATCHED, NemesIIS fix: PATCHED | key mode Remove | keys rotated <date time>; Force = true rotates again
exit=0
```

And the all-in-one script now finishes:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Invoke-AltecIISFix.ps1; "exit=$LASTEXITCODE"
```

Expected last lines:

```
RESULT: COMPLETE | Host: LAB01 | NemesIIS: PATCHED | IIS2Bleed: PATCHED | keys: ALREADY_DONE | both fixes in effect; machine keys rotated
exit=0
```

## Step 7. Rollback from the KeyBackup folder

This puts the old key back. It is also the set-up for the Replace test.

```powershell
$b = (Get-ItemProperty HKLM:\SOFTWARE\Altec\IISFix).BackupFolder
Copy-Item (Join-Path $b 'C__inetpub_labkeys_web.config') C:\inetpub\labkeys\web.config -Force
iisreset
Get-FileHash C:\inetpub\labkeys\web.config, C:\Lab\labkeys-web.config.original | Format-Table Hash
(Invoke-WebRequest http://localhost/labkeys/default.aspx -UseBasicParsing).Content
```

Expected: `Internet services successfully restarted`, two identical hashes, and `LABKEYS OK`.

Look at the auto-generated key backup. It lists what was removed, with the data as Base64:

```powershell
$j = Get-Content (Join-Path $b 'AutoGenKeys.json') -Raw | ConvertFrom-Json
$j | Format-Table Source, SubKey, Name, Kind
```

Expected: one or more rows whose `Name` starts with `AutoGenKey`. `Source` is `HKLM (Registry64)`, `HKLM (Registry32)` or `HKU profile of S-1-5-...`.

Restore test, only if there is a row with `Source` = `HKLM (Registry64)` (skip it otherwise and say so in your report):

```powershell
$e = @($j | Where-Object { $_.Source -eq 'HKLM (Registry64)' -and $_.Kind -eq 'Binary' })[0]
$e | Format-List Source, SubKey, Name, Kind
iisreset /stop
New-Item -Path "HKLM:\$($e.SubKey)" -Force | Out-Null
New-ItemProperty -Path "HKLM:\$($e.SubKey)" -Name $e.Name -PropertyType Binary -Value ([Convert]::FromBase64String($e.Data)) -Force | Out-Null
iisreset /start
(Get-ItemProperty "HKLM:\$($e.SubKey)").($e.Name).Length
(Invoke-WebRequest http://localhost/labauto/default.aspx -UseBasicParsing).Content
```

Expected: a byte count (1024 for `AutoGenKeyV4`) and `LABKEYS OK`.

Rows whose `Source` starts with `HKU profile` belong to an application pool's own profile. Their `SubKey` may start with a temporary name (`AltecIISFix_S_1_5_...`) instead of the account's SID. Restoring those needs `reg load` of that profile's `NTUSER.DAT` by hand; do not test it here, but note in your report whether such rows exist.

## Step 8. Key rotation with Replace

The marker from Step 6 is still there, so `Force` is needed.

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Invoke-AltecIISKeyRotation.ps1 -Apply true -KeyMode Replace; "exit=$LASTEXITCODE"
```

Expected: `RESULT: ALREADY_DONE | ...` and `exit=0`, and the file is unchanged (it still holds the old key from Step 7).

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Invoke-AltecIISKeyRotation.ps1 -Apply true -KeyMode Replace -Force true; "exit=$LASTEXITCODE"
```

Expected:

```
RESULT: DONE | Host: LAB01 | key rotation | IIS2Bleed fix: PATCHED, NemesIIS fix: PATCHED | key mode Replace | 1 config file(s) changed (Replace), auto-generated keys cleared for <n> app pool(s); users must sign in again
exit=0
```

Check:

```powershell
[xml]$new = Get-Content C:\inetpub\labkeys\web.config -Raw
$mk = $new.configuration.'system.web'.machineKey
"validationKey: {0} characters, changed: {1}" -f $mk.validationKey.Length, ($mk.validationKey -notlike '0123456789ABCDEF*')
"decryptionKey: {0} characters, changed: {1}" -f $mk.decryptionKey.Length, ($mk.decryptionKey -notlike '0123456789ABCDEF*')
"both hex only: {0}" -f (($mk.validationKey + $mk.decryptionKey) -match '^[0-9A-F]+$')
$mk.validation; $mk.decryption
(Invoke-WebRequest http://localhost/labkeys/default.aspx -UseBasicParsing).Content
Get-ChildItem C:\ProgramData\Altec\IISFix\KeyBackup | Format-Table Name
(Get-ItemProperty HKLM:\SOFTWARE\Altec\IISFix).KeyMode
```

Expected:

```
validationKey: 128 characters, changed: True
decryptionKey: 64 characters, changed: True
both hex only: True
HMACSHA256
AES
<html>...LABKEYS OK ...
```

Two dated folders under `KeyBackup` (one from Step 6, one from now), and `KeyMode` = `Replace`.

## Step 9. Finish

```powershell
Stop-Transcript
Select-String -Path C:\Lab\IISFix-labtest.txt -Pattern 'LabOnly-NotARealPassword' | Measure-Object | Select-Object Count
Select-String -Path C:\Lab\IISFix-labtest.txt -Pattern '^RESULT:' | ForEach-Object { $_.Line }
```

Expected: the password count is the number of times **you** typed or displayed it in Step 0 (the here-string), and no `RESULT:` line or script table contains it. Check the hits by eye: none may be in script output.

Send back `C:\Lab\IISFix-labtest.txt` and the `.evtx` files under `C:\ProgramData\Altec\IISFix`.

Clean up, or revert the VM to its snapshot:

```powershell
& "$env:windir\System32\inetsrv\appcmd.exe" delete app "Default Web Site/labkeys"
& "$env:windir\System32\inetsrv\appcmd.exe" delete app "Default Web Site/labauto"
Remove-Item C:\inetpub\labkeys, C:\inetpub\labauto -Recurse -Force
Remove-Item C:\ProgramData\Altec\IISFix -Recurse -Force      # holds the old lab keys
Remove-Item HKLM:\SOFTWARE\Altec\IISFix -Recurse -Force
```

## Not covered by this test

Test these separately before relying on them:

- The `Reboot` action and `RebootAfter` (schedule with a long delay, check the on-screen warning, cancel with `shutdown /a`).
- A run started by NinjaOne as SYSTEM, including script variables and the `ResultField` custom field.
- Server 2016 (servicing stack update, then the OS update) and Server 2025 (checkpoint update, package signature of the newer update format).
- A server where the Windows Update service is disabled.
- A server below the July 2025 update (expected: `REVIEW`, nothing installed).
- A failed or interrupted download.
- A site with an application pool that runs as a domain account, and a 32-bit application pool.

## If a step fails

1. Do not go on to the next step.
2. `Stop-Transcript`, and keep `C:\Lab\IISFix-labtest.txt`.
3. If the failure was in Step 6 or 8 and a site does not load: `iisreset /start`, then the rollback in Step 7.
4. If the failure was in Step 3: check `Get-Service wuauserv` has its original start type, and look at the `.evtx` log named after the KB in `C:\ProgramData\Altec\IISFix`.
5. Revert the VM to its snapshot before testing a corrected version.
