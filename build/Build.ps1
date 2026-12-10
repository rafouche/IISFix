#Requires -Version 5.1
<#
.SYNOPSIS
    Rebuilds the stand-alone scripts in the repository root from src\.

.DESCRIPTION
    Each file in src\ is a template. A line that reads "#include lib/Name.ps1" is replaced with the content of
    src\lib\Name.ps1. The result is written to the repository root as an ASCII file with Windows line endings.
    The build stops if any file contains a non-ASCII character.

    Edit src\ and src\lib\, never the scripts in the repository root.

.EXAMPLE
    .\build\Build.ps1
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$src  = Join-Path $root 'src'

foreach ($template in @(Get-ChildItem -LiteralPath $src -Filter '*.ps1' -File | Sort-Object Name)) {
    $out   = New-Object System.Collections.Generic.List[string]
    $first = $true
    foreach ($line in [System.IO.File]::ReadAllLines($template.FullName)) {
        if ($line -match '^#include\s+(\S+)\s*$') {
            $part = Join-Path $src $Matches[1]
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
    $text = ($out -join "`r`n") + "`r`n"
    if ($text -match '[^\x00-\x7F]') { throw "$($template.Name): non-ASCII character found; scripts must be ASCII only." }
    $target = Join-Path $root $template.Name
    [System.IO.File]::WriteAllText($target, $text, (New-Object System.Text.ASCIIEncoding))
    Write-Output "built $($template.Name) ($($out.Count) lines)"
}
