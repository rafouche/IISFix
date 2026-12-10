#Requires -Version 5.1
<#
.SYNOPSIS
    Offline self-test for the Altec IIS fix scripts. Changes nothing and needs no network.

.DESCRIPTION
    Run this on any Windows machine with Windows PowerShell 5.1 after editing src\ or the patch data.
    It also runs under PowerShell 7 on Windows, Linux or macOS (used for checks during development), but
    only a run under Windows PowerShell 5.1 proves the scripts parse on the version they target.
      1. Parses every script with the real PowerShell parser and checks it is ASCII only, has Windows
         line endings, uses no PowerShell 7-only syntax, and that the scripts in the repository root
         match what build\Build.ps1 would produce from src\.
      2. Loads the function libraries and checks the decision logic with made-up inputs
         (which KB a server needs, PATCHED / NOT_PATCHED / REBOOT_REQUIRED / REVIEW, wusa exit codes,
         download address rules, web.config machineKey handling).
    It writes one temporary web.config in the temp folder and deletes it. It does not test anything that
    touches the system: registry reads, file version scans, downloads,
    wusa, iisreset. Those need a run on a test server.

    Exit 0 = all checks passed. Exit 1 = at least one check failed.

.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Test-AltecIISFixLogic.ps1
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$root      = Split-Path -Parent $PSScriptRoot
$failCount = 0
$passCount = 0

function Assert-AltecEqual {
    param([string]$Name, $Expected, $Actual)
    if ([string]$Expected -eq [string]$Actual) {
        $script:passCount++
    } else {
        $script:failCount++
        Write-Output "FAIL  $Name  (expected '$Expected', got '$Actual')"
    }
}

# ---------------- 1. parse and ASCII ----------------
$files = @(Get-ChildItem -LiteralPath $root -Filter '*.ps1' -File -Recurse)
foreach ($f in $files) {
    $tokens = $null
    $errors = $null
    $null = [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$tokens, [ref]$errors)
    Assert-AltecEqual "parse: $($f.Name)" 0 (@($errors).Count)
    foreach ($e in @($errors)) { Write-Output "      line $($e.Extent.StartLineNumber): $($e.Message)" }
    $bytes    = [System.IO.File]::ReadAllBytes($f.FullName)
    $nonAscii = @($bytes | Where-Object { $_ -gt 127 }).Count
    Assert-AltecEqual "ascii: $($f.Name)" 0 $nonAscii

    # Windows line endings only: every LF must follow a CR
    $text   = [System.Text.Encoding]::ASCII.GetString($bytes)
    $bareLf = [regex]::Matches($text, '(?<!\r)\n').Count
    Assert-AltecEqual "line endings: $($f.Name)" 0 $bareLf
}

# PowerShell 7-only syntax must not appear in the scripts. Windows PowerShell 5.1 reports it as a parse error
# above; this catches it when the self-test itself runs under PowerShell 7.
$ps7Nodes  = @('TernaryExpressionAst', 'PipelineChainAst')
$ps7Tokens = @('QuestionQuestion', 'QuestionQuestionEquals', 'QuestionDot', 'QuestionLBracket')
foreach ($f in $files) {
    $tokens = $null
    $errors = $null
    $ast    = [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$tokens, [ref]$errors)
    $nodes  = @($ast.FindAll({ param($n) $ps7Nodes -contains $n.GetType().Name }, $true))
    $toks   = @($tokens | Where-Object { $ps7Tokens -contains [string]$_.Kind })
    Assert-AltecEqual "no PowerShell 7 syntax: $($f.Name)" 0 ($nodes.Count + $toks.Count)
    foreach ($n in $nodes) { Write-Output "      line $($n.Extent.StartLineNumber): $($n.Extent.Text)" }
    foreach ($t in $toks)  { Write-Output "      line $($t.Extent.StartLineNumber): $($t.Text)" }
}

# The stand-alone scripts in the repository root must be exactly what the build makes from src
$srcDir    = Join-Path $root 'src'
$templates = @(Get-ChildItem -LiteralPath $srcDir -Filter '*.ps1' -File)
Assert-AltecEqual 'build: six templates' 6 $templates.Count
foreach ($template in $templates) {
    $out   = New-Object System.Collections.Generic.List[string]
    $first = $true
    foreach ($line in [System.IO.File]::ReadAllLines($template.FullName)) {
        if ($line -match '^#include\s+(\S+)\s*$') {
            $part = $srcDir
            foreach ($piece in ($Matches[1] -split '[\\/]')) { $part = Join-Path $part $piece }
            foreach ($partLine in [System.IO.File]::ReadAllLines($part)) { $out.Add($partLine) }
        } else {
            $out.Add($line)
        }
        if ($first) {
            $out.Add('# GENERATED FILE. Edit src\ and run build\Build.ps1; do not edit this copy.')
            $out.Add('')
            $first = $false
        }
    }
    $expected = ($out -join "`r`n") + "`r`n"
    $builtPath = Join-Path $root $template.Name
    $actual = ''
    if (Test-Path -LiteralPath $builtPath) { $actual = [System.IO.File]::ReadAllText($builtPath, [System.Text.Encoding]::ASCII) }
    Assert-AltecEqual "build: root copy is current: $($template.Name)" $true ($expected -ceq $actual)

    # Every stand-alone script carries the last-resort error guard (unhandled error = exit 4, never PowerShell's exit 1)
    $tokens = $null
    $errors = $null
    $ast    = [System.Management.Automation.Language.Parser]::ParseInput($actual, [ref]$tokens, [ref]$errors)
    Assert-AltecEqual "error guard present: $($template.Name)" $true ([bool]$ast.Find({ param($n) $n -is [System.Management.Automation.Language.TrapStatementAst] }, $false))
}

# ---------------- 2. logic ----------------
$lib = Join-Path (Join-Path $root 'src') 'lib'
. (Join-Path $lib 'Common.ps1')
. (Join-Path $lib 'PatchData.ps1')
. (Join-Path $lib 'NetCheck.ps1')
. (Join-Path $lib 'ConfigScan.ps1')
. (Join-Path $lib 'OsCheck.ps1')
. (Join-Path $lib 'Installer.ps1')
. (Join-Path $lib 'KeyRotation.ps1')

# settings: parameter, then environment variable, then default
$env:AltecSelfTestSetting = 'fromEnv'
Assert-AltecEqual 'setting: parameter wins'  'fromParam' (Resolve-AltecSetting -Name 'AltecSelfTestSetting' -Value 'fromParam' -Default 'def')
Assert-AltecEqual 'setting: env is second'   'fromEnv'   (Resolve-AltecSetting -Name 'AltecSelfTestSetting' -Value '' -Default 'def')
Remove-Item Env:\AltecSelfTestSetting
Assert-AltecEqual 'setting: default is last' 'def'       (Resolve-AltecSetting -Name 'AltecSelfTestSetting' -Value $null -Default 'def')
Assert-AltecEqual 'bool: true'   $true  (ConvertTo-AltecBool 'True')
Assert-AltecEqual 'bool: 1'      $true  (ConvertTo-AltecBool '1')
Assert-AltecEqual 'bool: empty'  $false (ConvertTo-AltecBool '')
Assert-AltecEqual 'bool: false'  $false (ConvertTo-AltecBool 'false')
Assert-AltecEqual 'int: number'  600    (ConvertTo-AltecInt '600' 300)
Assert-AltecEqual 'int: junk'    300    (ConvertTo-AltecInt 'abc' 300)

# every status has an exit code, and the action-needed ones are not 0
foreach ($s in 'PATCHED','DONE','COMPLETE','ALREADY_DONE','REPORT_ONLY','NOT_PATCHED','REBOOT_REQUIRED','OUT_OF_SCOPE','ERROR','REVIEW','KEYS_TO_REVIEW','FAILED','BLOCKED') {
    Assert-AltecEqual "exit code exists: $s" $true ($AltecExitCodes.ContainsKey($s))
}
Assert-AltecEqual 'exit code: NOT_PATCHED' 1 $AltecExitCodes['NOT_PATCHED']
Assert-AltecEqual 'exit code: FAILED'      7 $AltecExitCodes['FAILED']

# NemesIIS plan: which KB each server needs
$plan = @(Get-AltecNetPlan -Build 20348 -Net4Line '4.8' -Has35 $true)
Assert-AltecEqual 'plan 2022/4.8: items' 2 $plan.Count
Assert-AltecEqual 'plan 2022/4.8: KB'    'KB5137287' $plan[0].KB
$plan = @(Get-AltecNetPlan -Build 20348 -Net4Line '4.8.1' -Has35 $false)
Assert-AltecEqual 'plan 2022/4.8.1: items' 1 $plan.Count
Assert-AltecEqual 'plan 2022/4.8.1: KB'    'KB5137284' $plan[0].KB
$plan = @(Get-AltecNetPlan -Build 17763 -Net4Line '4.7.2' -Has35 $false)
Assert-AltecEqual 'plan 2019/4.7.2: KB' 'KB5137290' $plan[0].KB
$plan = @(Get-AltecNetPlan -Build 17763 -Net4Line '4.8' -Has35 $false)
Assert-AltecEqual 'plan 2019/4.8: KB' 'KB5137289' $plan[0].KB
$plan = @(Get-AltecNetPlan -Build 14393 -Net4Line '4.8' -Has35 $true)
Assert-AltecEqual 'plan 2016/4.8: items' 3 $plan.Count
Assert-AltecEqual 'plan 2016/4.8: .NET KB' 'KB5137295' $plan[1].KB
$plan = @(Get-AltecNetPlan -Build 26100 -Net4Line '4.8.1' -Has35 $false)
Assert-AltecEqual 'plan 2025: KB' 'KB5137282' $plan[0].KB
Assert-AltecEqual 'plan unknown build: items' 0 (@(Get-AltecNetPlan -Build 9600 -Net4Line '4.8' -Has35 $false).Count)

# .NET 3.5 fixed file version per OS, as Microsoft lists them for CVE-2026-142748
function Get-TestNet35Fixed {
    param([int]$Build, [string]$Net4Line)
    $row = @(Get-AltecNetPlan -Build $Build -Net4Line $Net4Line -Has35 $true | Where-Object { $_.Component -eq '.NET 3.5' })
    return $row[0].FixedText
}
Assert-AltecEqual 'plan 2025: .NET 3.5 fixed version'       '2.0.50727.9192' (Get-TestNet35Fixed 26100 '4.8.1')
Assert-AltecEqual 'plan 2022/4.8.1: .NET 3.5 fixed version' '2.0.50727.9192' (Get-TestNet35Fixed 20348 '4.8.1')
Assert-AltecEqual 'plan 2022/4.8: .NET 3.5 fixed version'   '2.0.50727.9192' (Get-TestNet35Fixed 20348 '4.8')
Assert-AltecEqual 'plan 2019/4.8: .NET 3.5 fixed version'   '2.0.50727.9077' (Get-TestNet35Fixed 17763 '4.8')
Assert-AltecEqual 'plan 2019/4.7.2: .NET 3.5 fixed version' '2.0.50727.9077' (Get-TestNet35Fixed 17763 '4.7.2')
Assert-AltecEqual 'plan 2016: .NET 3.5 fixed version'       '2.0.50727.8990' (Get-TestNet35Fixed 14393 '4.7.2')

# NemesIIS item states
function New-TestItem {
    param([bool]$Listed)
    $i = New-AltecCheckItem '.NET 4.8' 'KB5137289' 'v4' ([version]'4.8.4813.0')
    $i.KBListed = $Listed
    return $i
}
Assert-AltecEqual 'item: fixed file version'      'OK'           (Resolve-AltecNetItemState -Item (New-TestItem $false) -FoundVersion ([version]'4.8.4813.0') -Ubr 1 -RebootPending $false).State
Assert-AltecEqual 'item: newer file version'      'OK'           (Resolve-AltecNetItemState -Item (New-TestItem $false) -FoundVersion ([version]'4.8.4900.0') -Ubr 1 -RebootPending $false).State
Assert-AltecEqual 'item: old file, KB not listed' 'MISSING'      (Resolve-AltecNetItemState -Item (New-TestItem $false) -FoundVersion ([version]'4.8.4800.0') -Ubr 1 -RebootPending $false).State
Assert-AltecEqual 'item: old file, KB, reboot'    'NEEDS_REBOOT' (Resolve-AltecNetItemState -Item (New-TestItem $true)  -FoundVersion ([version]'4.8.4800.0') -Ubr 1 -RebootPending $true).State
Assert-AltecEqual 'item: old file, KB, no reboot' 'REVIEW'       (Resolve-AltecNetItemState -Item (New-TestItem $true)  -FoundVersion ([version]'4.8.4800.0') -Ubr 1 -RebootPending $false).State
Assert-AltecEqual 'item: no files, KB listed'     'OK (KB only)' (Resolve-AltecNetItemState -Item (New-TestItem $true)  -FoundVersion $null -Ubr 1 -RebootPending $false).State
Assert-AltecEqual 'item: no files, no KB'         'MISSING'      (Resolve-AltecNetItemState -Item (New-TestItem $false) -FoundVersion $null -Ubr 1 -RebootPending $false).State
$ubrItem = New-AltecCheckItem 'OS cumulative update' 'KB5134786' 'ubr' $null
Assert-AltecEqual 'item: 2016 OS build current' 'OK'      (Resolve-AltecNetItemState -Item $ubrItem -FoundVersion $null -Ubr 9782 -RebootPending $false).State
$ubrItem = New-AltecCheckItem 'OS cumulative update' 'KB5134786' 'ubr' $null
Assert-AltecEqual 'item: 2016 OS build old'     'MISSING' (Resolve-AltecNetItemState -Item $ubrItem -FoundVersion $null -Ubr 9615 -RebootPending $false).State

Assert-AltecEqual 'net status: nothing to check' 'OUT_OF_SCOPE'    (Resolve-AltecNetStatus -States @() -RebootPending $false)
Assert-AltecEqual 'net status: all OK'           'PATCHED'         (Resolve-AltecNetStatus -States @('OK', 'OK (KB only)') -RebootPending $false)
Assert-AltecEqual 'net status: one missing'      'NOT_PATCHED'     (Resolve-AltecNetStatus -States @('OK', 'MISSING') -RebootPending $true)
Assert-AltecEqual 'net status: review'           'REVIEW'          (Resolve-AltecNetStatus -States @('OK', 'REVIEW') -RebootPending $false)
Assert-AltecEqual 'net status: needs reboot'     'REBOOT_REQUIRED' (Resolve-AltecNetStatus -States @('NEEDS_REBOOT') -RebootPending $true)
Assert-AltecEqual 'net status: OK, reboot flag'  'REBOOT_REQUIRED' (Resolve-AltecNetStatus -States @('OK') -RebootPending $true)

# IIS2Bleed states
Assert-AltecEqual 'os: at fixed build'   'OK'           (Resolve-AltecOsState -Ubr 6016 -FixUbr 6016 -Hotpatched $false -HotpatchKB '' -KBListed $false -RebootPending $false)
Assert-AltecEqual 'os: below, no KB'     'MISSING'      (Resolve-AltecOsState -Ubr 6000 -FixUbr 6016 -Hotpatched $false -HotpatchKB '' -KBListed $false -RebootPending $false)
Assert-AltecEqual 'os: below, KB+reboot' 'NEEDS_REBOOT' (Resolve-AltecOsState -Ubr 6000 -FixUbr 6016 -Hotpatched $false -HotpatchKB '' -KBListed $true -RebootPending $true)
Assert-AltecEqual 'os: below, KB only'   'REVIEW'       (Resolve-AltecOsState -Ubr 6000 -FixUbr 6016 -Hotpatched $false -HotpatchKB '' -KBListed $true -RebootPending $false)
Assert-AltecEqual 'os: hotpatched'       'OK (hotpatch KB5134633)' (Resolve-AltecOsState -Ubr 33917 -FixUbr 34029 -Hotpatched $true -HotpatchKB 'KB5134633' -KBListed $false -RebootPending $false)
Assert-AltecEqual 'os status: missing'   'NOT_PATCHED'     (Resolve-AltecOsStatus -State 'MISSING' -RebootPending $false)
Assert-AltecEqual 'os status: ok'        'PATCHED'         (Resolve-AltecOsStatus -State 'OK' -RebootPending $false)
Assert-AltecEqual 'os status: ok+reboot' 'REBOOT_REQUIRED' (Resolve-AltecOsStatus -State 'OK' -RebootPending $true)

# patch data: every download address passes the address rules; anything else is refused
$allPackages = @()
foreach ($k in $AltecPatch.NetPackages.Keys) { $allPackages += $AltecPatch.NetPackages[$k] }
foreach ($k in $AltecPatch.OsPackages.Keys)  { $allPackages += $AltecPatch.OsPackages[$k] }
Assert-AltecEqual 'patch data: package count' 12 $allPackages.Count
foreach ($p in $allPackages) {
    Assert-AltecEqual "address ok: $($p.KB)" $true (Test-AltecDownloadUrl $p.Url)
    Assert-AltecEqual "address names its KB: $($p.KB)" $true ($p.Url -like "*-$($p.KB.ToLower())-*")
    Assert-AltecEqual "size is set: $($p.KB)" $true ([int]$p.SizeMB -gt 0)
    if ($p.NeedsUBR) { Assert-AltecEqual "prerequisite build is below the fixed build: $($p.KB)" $true ([int]$p.NeedsUBR -lt [int]$p.MinUBR) }
}
foreach ($b in 14393, 17763, 20348) {
    $withPrereq = @(@($AltecPatch.NetPackages[$b]) + @($AltecPatch.OsPackages[$b]) | Where-Object { $_ -and $_.MinUBR -and $_.NeedsUBR })
    Assert-AltecEqual "OS update for build $b carries Microsoft's prerequisite build" 1 $withPrereq.Count
}
Assert-AltecEqual 'address: http refused'       $false (Test-AltecDownloadUrl 'http://catalog.s.download.windowsupdate.com/c/x_1c509c9ac726c349e6699e40467cd1f30cb6568d.msu')
Assert-AltecEqual 'address: other host refused' $false (Test-AltecDownloadUrl 'https://example.com/x_1c509c9ac726c349e6699e40467cd1f30cb6568d.msu')
Assert-AltecEqual 'address: no hash refused'    $false (Test-AltecDownloadUrl 'https://catalog.s.download.windowsupdate.com/c/x.msu')

# package decisions
$lcu = @{ KB = 'KB5133464'; MinUBR = 6016 }
$net = @{ KB = 'KB5137287'; Net = '4.8' }
$ssu = @{ KB = 'KB5134638'; SkipAtUBR = 9782 }
Assert-AltecEqual 'decide: OS update due'            'Install' (Get-AltecPackageDecision -Package $lcu -Ubr 6000 -Build 20348 -Net4Line '4.8' -KBListed $false -HotpatchListed $false -RebootPending $false).Action
Assert-AltecEqual 'decide: OS build current'         'Skip'    (Get-AltecPackageDecision -Package $lcu -Ubr 6016 -Build 20348 -Net4Line '4.8' -KBListed $false -HotpatchListed $false -RebootPending $false).Action
Assert-AltecEqual 'decide: OS KB listed, reboot'     'Skip'    (Get-AltecPackageDecision -Package $lcu -Ubr 6000 -Build 20348 -Net4Line '4.8' -KBListed $true -HotpatchListed $false -RebootPending $true).Action
Assert-AltecEqual 'decide: OS KB listed, no reboot'  'Fail'    (Get-AltecPackageDecision -Package $lcu -Ubr 6000 -Build 20348 -Net4Line '4.8' -KBListed $true -HotpatchListed $false -RebootPending $false).Action
Assert-AltecEqual 'decide: hotpatched'               'Skip'    (Get-AltecPackageDecision -Package $lcu -Ubr 6000 -Build 20348 -Net4Line '4.8' -KBListed $false -HotpatchListed $true -RebootPending $false).Action
Assert-AltecEqual 'decide: .NET package due'         'Install' (Get-AltecPackageDecision -Package $net -Ubr 6000 -Build 20348 -Net4Line '4.8' -KBListed $false -HotpatchListed $false -RebootPending $false).Action
Assert-AltecEqual 'decide: .NET for other version'   'Skip'    (Get-AltecPackageDecision -Package $net -Ubr 6000 -Build 20348 -Net4Line '4.8.1' -KBListed $false -HotpatchListed $false -RebootPending $false).Action
Assert-AltecEqual 'decide: .NET version unknown'     'Install' (Get-AltecPackageDecision -Package $net -Ubr 6000 -Build 20348 -Net4Line 'unknown' -KBListed $false -HotpatchListed $false -RebootPending $false).Action
Assert-AltecEqual 'decide: .NET KB listed'           'Skip'    (Get-AltecPackageDecision -Package $net -Ubr 6000 -Build 20348 -Net4Line '4.8' -KBListed $true -HotpatchListed $false -RebootPending $false).Action
Assert-AltecEqual 'decide: 2016 SSU not needed'      'Skip'    (Get-AltecPackageDecision -Package $ssu -Ubr 9782 -Build 14393 -Net4Line '4.8' -KBListed $false -HotpatchListed $false -RebootPending $false).Action
Assert-AltecEqual 'decide: 2016 SSU needed'          'Install' (Get-AltecPackageDecision -Package $ssu -Ubr 9615 -Build 14393 -Net4Line '4.8' -KBListed $false -HotpatchListed $false -RebootPending $false).Action
$old = @{ KB = 'KB5133464'; MinUBR = 6016; NeedsUBR = 3932 }
Assert-AltecEqual 'decide: server too far behind'    'Fail'    (Get-AltecPackageDecision -Package $old -Ubr 3931 -Build 20348 -Net4Line '4.8' -KBListed $false -HotpatchListed $false -RebootPending $false).Action
Assert-AltecEqual 'decide: at prerequisite build'    'Install' (Get-AltecPackageDecision -Package $old -Ubr 3932 -Build 20348 -Net4Line '4.8' -KBListed $false -HotpatchListed $false -RebootPending $false).Action
Assert-AltecEqual 'decide: behind but already fixed' 'Skip'    (Get-AltecPackageDecision -Package $old -Ubr 6016 -Build 20348 -Net4Line '4.8' -KBListed $false -HotpatchListed $false -RebootPending $false).Action

# wusa exit codes
Assert-AltecEqual 'wusa: 0'                    $true  (ConvertTo-AltecWusaResult -ExitCode 0 -Package $lcu).Ok
Assert-AltecEqual 'wusa: 3010 ok'              $true  (ConvertTo-AltecWusaResult -ExitCode 3010 -Package $lcu).Ok
Assert-AltecEqual 'wusa: 3010 reboot'          $true  (ConvertTo-AltecWusaResult -ExitCode 3010 -Package $lcu).NeedReboot
Assert-AltecEqual 'wusa: already installed'    $true  (ConvertTo-AltecWusaResult -ExitCode 2359302 -Package $lcu).Ok
Assert-AltecEqual 'wusa: not applicable (OS)'  $false (ConvertTo-AltecWusaResult -ExitCode -2145124329 -Package $lcu).Ok
Assert-AltecEqual 'wusa: not applicable (.NET)' $true (ConvertTo-AltecWusaResult -ExitCode -2145124329 -Package $net).Ok
Assert-AltecEqual 'wusa: checkpoint not needed' $true (ConvertTo-AltecWusaResult -ExitCode -2145124329 -Package @{ KB = 'KB5043080'; Checkpoint = $true }).Ok
Assert-AltecEqual 'wusa: service disabled'     $false (ConvertTo-AltecWusaResult -ExitCode -2147023838 -Package $lcu).Ok

# web.config handling (in memory only)
$sample = '<configuration><connectionStrings><add name="Db" connectionString="Server=x;User Id=a;Password=secret" /><add name="Sso" connectionString="Server=x;Integrated Security=true" /></connectionStrings><system.web><machineKey validationKey="AAAA" decryptionKey="BBBB" validation="SHA1" decryption="AES" /></system.web></configuration>'
$doc = New-Object System.Xml.XmlDocument
$doc.LoadXml($sample)
$findings = @(Get-AltecKeyFinding -File 'test' -Doc $doc)
Assert-AltecEqual 'scan: explicit key found' 1 (@($findings | Where-Object { $_.Kind -eq 'explicit' }).Count)
Assert-AltecEqual 'scan: one password found' 1 (@($findings | Where-Object { $_.Kind -eq 'password' }).Count)
Assert-AltecEqual 'scan: values never returned' $false ((($findings | ForEach-Object { $_.Detail }) -join ' ') -match 'secret|AAAA|BBBB')

$keyMap = @{}
Assert-AltecEqual 'rotate Remove: elements changed' 1 (Update-AltecMachineKeyDoc -Doc $doc -KeyMode 'Remove' -KeyMap $keyMap)
$mk = $doc.SelectSingleNode('//machineKey')
Assert-AltecEqual 'rotate Remove: validationKey' 'AutoGenerate,IsolateApps' ($mk.GetAttribute('validationKey'))
Assert-AltecEqual 'rotate Remove: decryptionKey' 'AutoGenerate,IsolateApps' ($mk.GetAttribute('decryptionKey'))
Assert-AltecEqual 'rotate Remove: second run changes nothing' 0 (Update-AltecMachineKeyDoc -Doc $doc -KeyMode 'Remove' -KeyMap $keyMap)
Assert-AltecEqual 'scan after Remove: no explicit key' 0 (@(Get-AltecKeyFinding -File 'test' -Doc $doc | Where-Object { $_.Kind -eq 'explicit' }).Count)

$docA = New-Object System.Xml.XmlDocument
$docA.LoadXml($sample)
$docB = New-Object System.Xml.XmlDocument
$docB.LoadXml($sample)
$keyMap = @{}
$null = Update-AltecMachineKeyDoc -Doc $docA -KeyMode 'Replace' -KeyMap $keyMap
$null = Update-AltecMachineKeyDoc -Doc $docB -KeyMode 'Replace' -KeyMap $keyMap
$newA = $docA.SelectSingleNode('//machineKey')
$newB = $docB.SelectSingleNode('//machineKey')
Assert-AltecEqual 'rotate Replace: key changed'               $false ($newA.GetAttribute('validationKey') -eq 'AAAA')
Assert-AltecEqual 'rotate Replace: validationKey is 64 bytes' 128    ($newA.GetAttribute('validationKey').Length)
Assert-AltecEqual 'rotate Replace: AES key is 32 bytes'       64     ($newA.GetAttribute('decryptionKey').Length)
Assert-AltecEqual 'rotate Replace: shared key stays shared'   ($newA.GetAttribute('validationKey')) ($newB.GetAttribute('validationKey'))

$enc = New-Object System.Xml.XmlDocument
$enc.LoadXml('<configuration><system.web><machineKey configProtectionProvider="RsaProtectedConfigurationProvider"><EncryptedData /></machineKey></system.web></configuration>')
Assert-AltecEqual 'scan: encrypted section flagged'    'encrypted' (@(Get-AltecKeyFinding -File 'test' -Doc $enc)[0].Kind)
Assert-AltecEqual 'rotate: encrypted section untouched' 0 (Update-AltecMachineKeyDoc -Doc $enc -KeyMode 'Remove' -KeyMap @{})

$ext = New-Object System.Xml.XmlDocument
$ext.LoadXml('<configuration><connectionStrings configSource="conn.config" /><system.web><machineKey configSource="keys.config" /></system.web></configuration>')
$extFindings = @(Get-AltecKeyFinding -File 'test' -Doc $ext)
Assert-AltecEqual 'scan: machineKey in another file flagged'         1 (@($extFindings | Where-Object { $_.Kind -eq 'external' }).Count)
Assert-AltecEqual 'scan: connection strings in another file flagged' 1 (@($extFindings | Where-Object { $_.Kind -eq 'password' }).Count)
Assert-AltecEqual 'rotate: machineKey in another file untouched'     0 (Update-AltecMachineKeyDoc -Doc $ext -KeyMode 'Remove' -KeyMap @{})

# reading and saving a config file on disk (temporary folder only; the folder name has # and % in it on purpose)
$tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ('AltecIISFix #1 %20 ' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tempDir -Force | Out-Null
try {
    $tempFile = Join-Path $tempDir 'web.config'
    $original = "<?xml version=`"1.0`" encoding=`"utf-8`"?>`r`n<configuration>`r`n  <!-- keep me -->`r`n  <system.web>`r`n    <machineKey validationKey=`"AAAA`" decryptionKey=`"BBBB`" />`r`n  </system.web>`r`n</configuration>`r`n"
    [System.IO.File]::WriteAllText($tempFile, $original)
    $disk = Read-AltecXml $tempFile
    Assert-AltecEqual 'file: read from a folder with # and % in its name' 'configuration' $disk.DocumentElement.Name
    Assert-AltecEqual 'file: current size through a handle' ([System.IO.FileInfo]$tempFile).Length (Get-AltecFileLength $tempFile)
    $null = Update-AltecMachineKeyDoc -Doc $disk -KeyMode 'Remove' -KeyMap @{}
    $disk.Save($tempFile)
    $saved    = [System.IO.File]::ReadAllText($tempFile)
    $expected = $original.Replace('"AAAA"', '"AutoGenerate,IsolateApps"').Replace('"BBBB"', '"AutoGenerate,IsolateApps"')
    Assert-AltecEqual 'file: only the key attributes change on save' $expected $saved
    Assert-AltecEqual 'file: saved file reads back with no explicit key' 0 (@(Get-AltecKeyFinding -File 'test' -Doc (Read-AltecXml $tempFile) | Where-Object { $_.Kind -eq 'explicit' }).Count)
} finally {
    Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue
}
Assert-AltecEqual 'file: size of a missing file is -1' -1 (Get-AltecFileLength (Join-Path $tempDir 'missing.msu'))

# IIS site list from applicationHost.config (in memory only)
$appHost = New-Object System.Xml.XmlDocument
$appHost.LoadXml('<configuration><system.applicationHost><applicationPools><add name="A" /><add name="B"><processModel identityType="NetworkService" /></add></applicationPools><sites><site name="s"><application path="/"><virtualDirectory path="/" physicalPath="C:\inetpub\wwwroot" /></application></site></sites></system.applicationHost></configuration>')
$list = @(Get-AltecConfigFileList $appHost)
Assert-AltecEqual 'config list: site web.config first' 'C:\inetpub\wwwroot\web.config' $list[0]
Assert-AltecEqual 'config list: site + 4 machine-wide' 5 $list.Count
# a site on a drive that does not exist, a trailing backslash, and an environment variable must not stop the scan
$env:AltecSelfTestDir = 'D:\Sites'
$odd = New-Object System.Xml.XmlDocument
$odd.LoadXml('<configuration><system.applicationHost><sites><site name="s"><application path="/"><virtualDirectory path="/" physicalPath="0:\gone\app\" /><virtualDirectory path="/v" physicalPath="%AltecSelfTestDir%\v" /></application></site></sites></system.applicationHost></configuration>')
$oddList = @(Get-AltecConfigFileList $odd)
Remove-Item Env:\AltecSelfTestDir
Assert-AltecEqual 'config list: missing drive, trailing backslash' '0:\gone\app\web.config' $oddList[0]
Assert-AltecEqual 'config list: environment variable expanded'     'D:\Sites\v\web.config'  $oddList[1]
$pools = @(Get-AltecAppPoolAccount $appHost)
Assert-AltecEqual 'app pools: count' 2 $pools.Count
Assert-AltecEqual 'app pools: NetworkService SID' 'S-1-5-20' $pools[1].Sid

# ---------------- result ----------------
Write-Output ''
Write-Output "Self-test: $passCount passed, $failCount failed."
if ($failCount -gt 0) { exit 1 }
exit 0
