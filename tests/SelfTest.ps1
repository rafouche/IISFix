#Requires -Version 5.1
<#
.SYNOPSIS
    Offline self-test for Test-AltecIISFix.ps1. Changes nothing and needs no network.

.DESCRIPTION
    Run this on any Windows machine with Windows PowerShell 5.1 after editing the script or its patch data.
    It also runs under PowerShell 7 on Windows, Linux or macOS, but only a run under Windows PowerShell 5.1
    proves the script parses on the version it targets.
      1. Parses the script with the real PowerShell parser and checks it is ASCII only, has Windows line
         endings, uses no PowerShell 7-only syntax and carries the last-resort error guard.
      2. Loads the script's functions and data (the main part is not run) and checks the decision logic
         with made-up inputs, and that the script holds no command that could change a server.
      3. Runs the main part with stand-ins for everything that touches Windows.
    It writes one temporary web.config in the temp folder and deletes it. It does not test anything that
    touches the system: registry reads, file version scans, the installed-update list.

    Exit 0 = all checks passed. Exit 1 = at least one check failed.

.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\SelfTest.ps1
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

# The script carries the last-resort error guard (an unhandled error = exit 4, never PowerShell's own exit 1)
$scriptPath = Join-Path $root 'Test-AltecIISFix.ps1'
$tokens = $null
$errors = $null
$scriptAst = [System.Management.Automation.Language.Parser]::ParseFile($scriptPath, [ref]$tokens, [ref]$errors)
$scriptText = [System.IO.File]::ReadAllText($scriptPath)
Assert-AltecEqual 'error guard present' $true ([bool]$scriptAst.Find({ param($n) $n -is [System.Management.Automation.Language.TrapStatementAst] }, $false))
Assert-AltecEqual 'one script in the repository root' 1 (@(Get-ChildItem -LiteralPath $root -Filter '*.ps1' -File).Count)

# ---------------- 2. logic ----------------
# Load the script's functions and its $Altec... data tables without running its main part
$parts = New-Object System.Collections.Generic.List[string]
foreach ($st in $scriptAst.EndBlock.Statements) {
    $isFunction = $st -is [System.Management.Automation.Language.FunctionDefinitionAst]
    $isData     = ($st -is [System.Management.Automation.Language.AssignmentStatementAst]) -and ($st.Left.Extent.Text -like '$Altec*')
    if ($isFunction -or $isData) { $parts.Add($st.Extent.Text) }
}
Assert-AltecEqual 'loader: functions and data found' $true ($parts.Count -gt 25)
. ([scriptblock]::Create(($parts -join "`r`n")))

# settings: parameter, then environment variable, then default
$env:AltecSelfTestSetting = 'fromEnv'
Assert-AltecEqual 'setting: parameter wins'  'fromParam' (Resolve-AltecSetting -Name 'AltecSelfTestSetting' -Value 'fromParam' -Default 'def')
Assert-AltecEqual 'setting: env is second'   'fromEnv'   (Resolve-AltecSetting -Name 'AltecSelfTestSetting' -Value '' -Default 'def')
Remove-Item Env:\AltecSelfTestSetting
Assert-AltecEqual 'setting: default is last' 'def'       (Resolve-AltecSetting -Name 'AltecSelfTestSetting' -Value $null -Default 'def')

# every result has an exit code, and only PATCHED is 0
foreach ($s in 'PATCHED','NOT_PATCHED','REBOOT_REQUIRED','OUT_OF_SCOPE','ERROR','REVIEW') {
    Assert-AltecEqual "exit code is a number: $s" $true ($AltecExitCodes[$s] -is [int])
}
Assert-AltecEqual 'exit code: NOT_PATCHED' 10 $AltecExitCodes['NOT_PATCHED']
Assert-AltecEqual 'exit code: PATCHED'     0  $AltecExitCodes['PATCHED']
Assert-AltecEqual 'exit code: 1 is never used (PowerShell uses it for its own failures)' $false ($AltecExitCodes.Values -contains 1)
Assert-AltecEqual 'exit code: only PATCHED is 0' 1 (@($AltecExitCodes.Values | Where-Object { $_ -eq 0 }).Count)

# the script must not be able to change a server: none of these may appear in it
foreach ($word in 'wusa', 'shutdown', 'iisreset', 'Restart-Computer', 'DownloadFile', 'Invoke-WebRequest', 'Set-ItemProperty', 'New-ItemProperty', 'Remove-Item', 'Set-Content', 'reg.exe', 'Start-Process', '.Save(') {
    Assert-AltecEqual "read-only: script does not contain $word" $false ($scriptText.ToLower().Contains($word.ToLower()))
}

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
$ubrItem = New-AltecCheckItem 'OS cumulative update' 'KB5143581' 'ubr' $null
Assert-AltecEqual 'item: 2016 OS build current' 'OK'      (Resolve-AltecNetItemState -Item $ubrItem -FoundVersion $null -Ubr 9782 -RebootPending $false).State
$ubrItem = New-AltecCheckItem 'OS cumulative update' 'KB5143581' 'ubr' $null
Assert-AltecEqual 'item: 2016 OS build old'     'MISSING' (Resolve-AltecNetItemState -Item $ubrItem -FoundVersion $null -Ubr 9615 -RebootPending $false).State

Assert-AltecEqual 'net status: nothing to check' 'OUT_OF_SCOPE'    (Resolve-AltecNetStatus -States @() -RebootPending $false)
Assert-AltecEqual 'net status: all OK'           'PATCHED'         (Resolve-AltecNetStatus -States @('OK', 'OK (KB only)') -RebootPending $false)
Assert-AltecEqual 'net status: one missing'      'NOT_PATCHED'     (Resolve-AltecNetStatus -States @('OK', 'MISSING') -RebootPending $true)
Assert-AltecEqual 'net status: review'           'REVIEW'          (Resolve-AltecNetStatus -States @('OK', 'REVIEW') -RebootPending $false)
Assert-AltecEqual 'net status: needs reboot'     'REBOOT_REQUIRED' (Resolve-AltecNetStatus -States @('NEEDS_REBOOT') -RebootPending $true)
Assert-AltecEqual 'net status: fixed, unrelated restart pending' 'PATCHED' (Resolve-AltecNetStatus -States @('OK') -RebootPending $true)

# IIS2Bleed states
Assert-AltecEqual 'os: at fixed build'   'OK'           (Resolve-AltecOsState -Ubr 6019 -FixUbr 6019 -Hotpatched $false -HotpatchKB '' -KBListed $false -RebootPending $false)
Assert-AltecEqual 'os: below, no KB'     'MISSING'      (Resolve-AltecOsState -Ubr 6000 -FixUbr 6019 -Hotpatched $false -HotpatchKB '' -KBListed $false -RebootPending $false)
Assert-AltecEqual 'os: below, KB+reboot' 'NEEDS_REBOOT' (Resolve-AltecOsState -Ubr 6000 -FixUbr 6019 -Hotpatched $false -HotpatchKB '' -KBListed $true -RebootPending $true)
Assert-AltecEqual 'os: below, KB only'   'REVIEW'       (Resolve-AltecOsState -Ubr 6000 -FixUbr 6019 -Hotpatched $false -HotpatchKB '' -KBListed $true -RebootPending $false)
Assert-AltecEqual 'os: hotpatched'       'OK (hotpatch KB5143588)' (Resolve-AltecOsState -Ubr 33917 -FixUbr 34034 -Hotpatched $true -HotpatchKB 'KB5143588' -KBListed $false -RebootPending $false)
Assert-AltecEqual 'os status: missing'   'NOT_PATCHED'     (Resolve-AltecOsStatus -State 'MISSING' -RebootPending $false)
Assert-AltecEqual 'os status: ok'        'PATCHED'         (Resolve-AltecOsStatus -State 'OK' -RebootPending $false)
Assert-AltecEqual 'os status: fixed, unrelated restart pending' 'PATCHED' (Resolve-AltecOsStatus -State 'OK' -RebootPending $true)
Assert-AltecEqual 'os status: needs reboot' 'REBOOT_REQUIRED' (Resolve-AltecOsStatus -State 'NEEDS_REBOOT' -RebootPending $true)

# patch data: fixed OS builds, as Microsoft lists them for the December 10, 2026 out-of-band update
Assert-AltecEqual 'os fixed: 2016' 'KB5143581 9784'  ('{0} {1}' -f $AltecPatch.OsFixed[14393].KB, $AltecPatch.OsFixed[14393].UBR)
Assert-AltecEqual 'os fixed: 2019' 'KB5143582 9625'  ('{0} {1}' -f $AltecPatch.OsFixed[17763].KB, $AltecPatch.OsFixed[17763].UBR)
Assert-AltecEqual 'os fixed: 2022' 'KB5143584 6019'  ('{0} {1}' -f $AltecPatch.OsFixed[20348].KB, $AltecPatch.OsFixed[20348].UBR)
Assert-AltecEqual 'os fixed: 2025' 'KB5143580 34034' ('{0} {1}' -f $AltecPatch.OsFixed[26100].KB, $AltecPatch.OsFixed[26100].UBR)
Assert-AltecEqual 'os fixed: 2025 hotpatch' 'KB5143588' $AltecPatch.OsFixed[26100].HotpatchKB

# web.config handling (in memory only)
$sample = '<configuration><connectionStrings><add name="Db" connectionString="Server=x;User Id=a;Password=secret" /><add name="Sso" connectionString="Server=x;Integrated Security=true" /></connectionStrings><system.web><machineKey validationKey="AAAA" decryptionKey="BBBB" validation="SHA1" decryption="AES" /></system.web></configuration>'
$doc = New-Object System.Xml.XmlDocument
$doc.LoadXml($sample)
$findings = @(Get-AltecKeyFinding -File 'test' -Doc $doc)
Assert-AltecEqual 'scan: explicit key found' 1 (@($findings | Where-Object { $_.Kind -eq 'explicit' }).Count)
Assert-AltecEqual 'scan: one password found' 1 (@($findings | Where-Object { $_.Kind -eq 'password' }).Count)
Assert-AltecEqual 'scan: values never returned' $false ((($findings | ForEach-Object { $_.Detail }) -join ' ') -match 'secret|AAAA|BBBB')

$enc = New-Object System.Xml.XmlDocument
$enc.LoadXml('<configuration><system.web><machineKey configProtectionProvider="RsaProtectedConfigurationProvider"><EncryptedData /></machineKey></system.web></configuration>')
Assert-AltecEqual 'scan: encrypted section flagged'    'encrypted' (@(Get-AltecKeyFinding -File 'test' -Doc $enc)[0].Kind)

$ext = New-Object System.Xml.XmlDocument
$ext.LoadXml('<configuration><connectionStrings configSource="conn.config" /><system.web><machineKey configSource="keys.config" /></system.web></configuration>')
$extFindings = @(Get-AltecKeyFinding -File 'test' -Doc $ext)
Assert-AltecEqual 'scan: machineKey in another file flagged'         1 (@($extFindings | Where-Object { $_.Kind -eq 'external' }).Count)
Assert-AltecEqual 'scan: connection strings in another file flagged' 1 (@($extFindings | Where-Object { $_.Kind -eq 'password' }).Count)

# reading a config file on disk (temporary folder only; the folder name has # and % in it on purpose)
$tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ('AltecIISFix #1 %20 ' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tempDir -Force | Out-Null
try {
    $tempFile = Join-Path $tempDir 'web.config'
    [System.IO.File]::WriteAllText($tempFile, '<configuration><system.web><machineKey validationKey="AAAA" decryptionKey="BBBB" /></system.web></configuration>')
    $before = (Get-FileHash -LiteralPath $tempFile).Hash
    $disk = Read-AltecXml $tempFile
    Assert-AltecEqual 'file: read from a folder with # and % in its name' 'configuration' $disk.DocumentElement.Name
    Assert-AltecEqual 'file: explicit key found on disk' 1 (@(Get-AltecKeyFinding -File 'test' -Doc $disk | Where-Object { $_.Kind -eq 'explicit' }).Count)
    Assert-AltecEqual 'file: reading does not change the file' $before (Get-FileHash -LiteralPath $tempFile).Hash
} finally {
    Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue
}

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

# ---------------- 3. the run itself, with the system parts replaced by stand-ins ----------------
# The main part of the script is run for real; only the functions that touch Windows are swapped for stand-ins
# that return a chosen answer.
$lastFunctionLine = 0
foreach ($st in $scriptAst.EndBlock.Statements) {
    if ($st -is [System.Management.Automation.Language.FunctionDefinitionAst]) { $lastFunctionLine = $st.Extent.EndLineNumber }
}
$mainParts = New-Object System.Collections.Generic.List[string]
foreach ($st in $scriptAst.EndBlock.Statements) {
    if ($st.Extent.StartLineNumber -gt $lastFunctionLine) { $mainParts.Add($st.Extent.Text) }
}
$mainBlock = [scriptblock]::Create(($mainParts -join "`r`n"))

function Invoke-TestRun {
    param([string]$TNet, [string]$TOs, [string[]]$TMissing = @(), [int]$TKeys = 0)
    $script:t = [pscustomobject]@{ Status = ''; Line = ''; Field = '' }
    $ResultField = ''
    $null = $ResultField

    function Test-AltecAdmin { return $true }
    function Write-AltecStatus { param($Text) }
    function Get-AltecFacts { return [pscustomobject]@{ Build = 20348; Ubr = 5000; OsName = 'Server 2022'; RebootPending = $false; RebootFlags = @(); LastBoot = $null; Net4Line = '4.8'; IsServer = $true } }
    function Get-AltecNetStatus { param($Facts) return [pscustomobject]@{ Status = $TNet; Checks = @($TMissing | ForEach-Object { [pscustomobject]@{ KB = $_; State = 'MISSING' } }); NetText = '.NET 4.8'; Indicators = @() } }
    function Get-AltecOsStatus  { param($Facts) return [pscustomobject]@{ Status = $TOs; Covered = ($TOs -ne 'OUT_OF_SCOPE'); Checks = @(); Http = $null; KeyItems = @(); KeyCount = $TKeys; ManualKeyCount = 0; PwdCount = 0 } }
    function Show-AltecNetStatus { param($Shown) }
    function Show-AltecOsStatus { param($Shown) }
    function Complete-AltecRun { param($Status, $Line, $FieldText, $ResultField) $script:t.Status = $Status; $script:t.Line = $Line; $script:t.Field = $FieldText }

    $null = . $mainBlock
    return $script:t
}

$run = Invoke-TestRun -TNet 'NOT_PATCHED' -TOs 'NOT_PATCHED' -TMissing 'KB5137287'
Assert-AltecEqual 'run: both missing'           'NOT_PATCHED' $run.Status
Assert-AltecEqual 'run: result line format'     $true ($run.Line -like 'RESULT: NOT_PATCHED | Host: * | NemesIIS: NOT_PATCHED | Windows: NOT_PATCHED | missing: KB5137287;*')
Assert-AltecEqual 'run: field starts with the result' $true ($run.Field -like 'NOT_PATCHED | Server 2022 20348.5000 | *')
Assert-AltecEqual 'run: only .NET missing'      'NOT_PATCHED' (Invoke-TestRun -TNet 'NOT_PATCHED' -TOs 'PATCHED').Status
Assert-AltecEqual 'run: only Windows missing'   'NOT_PATCHED' (Invoke-TestRun -TNet 'PATCHED' -TOs 'NOT_PATCHED').Status
Assert-AltecEqual 'run: missing beats restart'  'NOT_PATCHED' (Invoke-TestRun -TNet 'REBOOT_REQUIRED' -TOs 'NOT_PATCHED').Status
Assert-AltecEqual 'run: restart needed'         'REBOOT_REQUIRED' (Invoke-TestRun -TNet 'PATCHED' -TOs 'REBOOT_REQUIRED').Status
Assert-AltecEqual 'run: review beats restart'   'REVIEW' (Invoke-TestRun -TNet 'REVIEW' -TOs 'REBOOT_REQUIRED').Status
Assert-AltecEqual 'run: both patched'           'PATCHED' (Invoke-TestRun -TNet 'PATCHED' -TOs 'PATCHED').Status
$run = Invoke-TestRun -TNet 'PATCHED' -TOs 'PATCHED' -TKeys 2
Assert-AltecEqual 'run: keys in web.config do not change the result' 'PATCHED' $run.Status
Assert-AltecEqual 'run: keys are mentioned'     $true ($run.Line -like '*web.config holds 2 machineKey(s)*')
Assert-AltecEqual 'run: not a covered server'   'OUT_OF_SCOPE' (Invoke-TestRun -TNet 'OUT_OF_SCOPE' -TOs 'OUT_OF_SCOPE').Status
Assert-AltecEqual 'run: half covered needs a person' 'REVIEW' (Invoke-TestRun -TNet 'PATCHED' -TOs 'OUT_OF_SCOPE').Status

# ---------------- result ----------------
Write-Output ''
Write-Output "Self-test: $passCount passed, $failCount failed."
if ($failCount -gt 0) { exit 1 }
exit 0
