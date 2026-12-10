#region IIS configuration scan (machine keys and connection-string passwords). Read-only. Never returns key or password values.

function Read-AltecXml {
    param([string]$Path)
    # Read through a file stream: XmlDocument.Load(path) treats the path as a web address, which goes wrong
    # for folder names with # or % in them. No resolver, so the file cannot pull in anything from outside.
    # XmlTextReader (not XmlReader.Create) on purpose: it leaves line endings alone, so a file that is saved
    # again keeps its Windows line endings and only the changed attributes differ.
    $doc = New-Object System.Xml.XmlDocument
    $doc.PreserveWhitespace = $true
    $doc.XmlResolver = $null
    $stream = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
    try {
        $reader = New-Object System.Xml.XmlTextReader -ArgumentList $stream
        $reader.XmlResolver = $null
        try { $doc.Load($reader) } finally { $reader.Close() }
    } finally {
        $stream.Dispose()
    }
    return , $doc   # the comma stops PowerShell unrolling the document into its child nodes
}

function Get-AltecAppHostConfig {
    # applicationHost.config as XML, or $null when IIS is not installed
    $path = Join-Path (Get-AltecSystemDir) 'inetsrv\config\applicationHost.config'
    if (-not (Test-Path -LiteralPath $path)) { return $null }
    return , (Read-AltecXml $path)
}

function Get-AltecConfigFileList {
    # web.config path of every IIS site, application and virtual directory, plus the machine-wide web.config files.
    # Returns paths whether or not the files exist. No system access beyond the XML it is given.
    param($AppHost)
    $files = New-Object System.Collections.Generic.List[string]
    if ($null -ne $AppHost) {
        foreach ($vd in $AppHost.SelectNodes('//sites/site/application/virtualDirectory')) {
            $pp = $vd.GetAttribute('physicalPath')
            if (-not $pp) { continue }
            # Plain text join: Join-Path throws when the drive in physicalPath does not exist on this server
            $wc = ([Environment]::ExpandEnvironmentVariables($pp)).TrimEnd('\', '/') + '\web.config'
            if (-not $files.Contains($wc)) { $files.Add($wc) }
        }
    }
    $fw = "$env:windir\Microsoft.NET"
    foreach ($f in @("$fw\Framework64\v4.0.30319\Config\web.config", "$fw\Framework\v4.0.30319\Config\web.config",
                     "$fw\Framework64\v2.0.50727\CONFIG\web.config", "$fw\Framework\v2.0.50727\CONFIG\web.config")) {
        if (-not $files.Contains($f)) { $files.Add($f) }
    }
    return $files.ToArray()
}

function Test-AltecExplicitKey {
    # True when a machineKey attribute holds a real key (not empty, not AutoGenerate)
    param([string]$Value)
    return ([bool]$Value -and $Value -notlike 'AutoGenerate*')
}

function Get-AltecKeyFinding {
    # Findings in one parsed config file. No system access.
    #   Kind: explicit (machineKey written into the file), encrypted (protected section),
    #         external (section kept in another file through configSource), password (connection string)
    param([string]$File, $Doc)
    $out = New-Object System.Collections.Generic.List[object]
    # local-name() also matches old web.config files that declare a namespace
    foreach ($mk in $Doc.SelectNodes("//*[local-name()='machineKey']")) {
        if ($mk.GetAttribute('configProtectionProvider')) {
            $out.Add([pscustomobject]@{ File = $File; Kind = 'encrypted'; Detail = 'encrypted machineKey section; rotate by hand' })
        }
        elseif ($mk.GetAttribute('configSource')) {
            $out.Add([pscustomobject]@{ File = $File; Kind = 'external'; Detail = "machineKey is kept in another file ($($mk.GetAttribute('configSource'))); check and rotate by hand" })
        }
        elseif ((Test-AltecExplicitKey $mk.GetAttribute('validationKey')) -or (Test-AltecExplicitKey $mk.GetAttribute('decryptionKey'))) {
            $out.Add([pscustomobject]@{ File = $File; Kind = 'explicit'; Detail = 'machineKey written into the file' })
        }
    }
    foreach ($cs in $Doc.SelectNodes("//*[local-name()='connectionStrings']")) {
        if ($cs.GetAttribute('configProtectionProvider')) {
            $out.Add([pscustomobject]@{ File = $File; Kind = 'password'; Detail = 'encrypted connectionStrings section; check for passwords by hand' })
            continue
        }
        if ($cs.GetAttribute('configSource')) {
            $out.Add([pscustomobject]@{ File = $File; Kind = 'password'; Detail = "connection strings are kept in another file ($($cs.GetAttribute('configSource'))); check for passwords by hand" })
            continue
        }
        foreach ($add in $cs.SelectNodes("*[local-name()='add']")) {
            if ($add.GetAttribute('connectionString') -match '(?i)(^|;)\s*(password|pwd)\s*=') {
                $out.Add([pscustomobject]@{ File = $File; Kind = 'password'; Detail = "connection string '$($add.GetAttribute('name'))' contains a password" })
            }
        }
    }
    return $out.ToArray()
}

function Get-AltecKeyInventory {
    # One row per finding across all IIS and machine-wide config files
    param($AppHost)
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($f in @(Get-AltecConfigFileList $AppHost)) {
        if (-not (Test-Path -LiteralPath $f)) { continue }
        try {
            $doc = Read-AltecXml $f
            foreach ($row in @(Get-AltecKeyFinding -File $f -Doc $doc)) { $out.Add($row) }
        } catch {
            $out.Add([pscustomobject]@{ File = $f; Kind = 'unreadable'; Detail = 'could not read or parse; check by hand' })
        }
    }
    return $out.ToArray()
}

function Get-AltecHttpState {
    # HTTP.sys protocol switches. Absent values mean the Windows default.
    $p     = 'SYSTEM\CurrentControlSet\Services\HTTP\Parameters'
    $tls   = Get-AltecRegValue $p 'EnableHttp2Tls'
    $clear = Get-AltecRegValue $p 'EnableHttp2Cleartext'
    $h3    = Get-AltecRegValue $p 'EnableHttp3'

    if     ($null -eq $tls)   { $tlsText = 'on (default)' } elseif ($tls -eq 0)   { $tlsText = 'off' }   else { $tlsText = 'on' }
    if     ($null -eq $clear) { $clearText = 'not set' }    elseif ($clear -eq 0) { $clearText = 'off' } else { $clearText = 'on' }
    if     ($null -eq $h3)    { $h3Text = 'not set' }       elseif ($h3 -eq 0)    { $h3Text = 'off' }    else { $h3Text = 'on' }

    return [pscustomobject]@{ Http2Tls = $tlsText; Http2Cleartext = $clearText; Http3 = $h3Text }
}

#endregion
