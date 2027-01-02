param(
    [Parameter(Mandatory = $true)]
    [string[]]$Files,
    [string]$Thumbprint = $env:NG_SIGN_THUMBPRINT,
    [string]$PfxPath = $env:NG_SIGN_PFX_PATH,
    [string]$PfxPassword = $env:NG_SIGN_PFX_PASSWORD,
    [string]$CustomCommand = $env:NG_SIGN_COMMAND,
    [string]$TimestampUrl = $env:NG_SIGN_TIMESTAMP_URL,
    [switch]$NoTimestamp,
    [switch]$RequireTrustedChain,
    [string]$Description = 'Netground'
)

$ErrorActionPreference = 'Stop'

function Resolve-SignTool {
    $cmd = Get-Command 'signtool.exe' -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $kitsRoot = 'C:\Program Files (x86)\Windows Kits\10\bin'
    if (Test-Path $kitsRoot) {
        $found = Get-ChildItem -Path $kitsRoot -Recurse -Filter 'signtool.exe' -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -match '\\x64\\signtool\.exe$' } |
            Sort-Object FullName -Descending |
            Select-Object -First 1
        if ($found) { return $found.FullName }
    }
    throw 'signtool.exe not found in PATH or Windows Kits 10.'
}

foreach ($f in $Files) {
    if (-not (Test-Path -LiteralPath $f)) {
        throw "Target file not found: $f"
    }
}

$mode = if ($CustomCommand) {
    'custom'
} elseif ($PfxPath) {
    if (-not (Test-Path -LiteralPath $PfxPath)) {
        throw "PFX file not found: $PfxPath"
    }
    'pfx'
} elseif ($Thumbprint) {
    'thumbprint'
} else {
    throw 'Specify one of: -Thumbprint (NG_SIGN_THUMBPRINT), -PfxPath (NG_SIGN_PFX_PATH), or -CustomCommand (NG_SIGN_COMMAND).'
}

$signTool = if ($mode -ne 'custom' -or $RequireTrustedChain) { Resolve-SignTool } else { $null }
$results = @()

foreach ($file in $Files) {
    $fullPath = (Resolve-Path -LiteralPath $file).Path

    if ($mode -eq 'custom') {
        $cmdLine = $CustomCommand.Replace('%1', "`"$fullPath`"")
        & cmd.exe /c $cmdLine
        if ($LASTEXITCODE -ne 0) {
            throw "Custom signing command failed for $fullPath (exit $LASTEXITCODE)."
        }
    } else {
        $args = @('sign', '/fd', 'SHA256', '/d', $Description)
        if ($mode -eq 'thumbprint') {
            $args += @('/sha1', $Thumbprint)
        } else {
            $args += @('/f', $PfxPath)
            if ($PfxPassword) {
                $args += @('/p', $PfxPassword)
            }
        }
        if ($TimestampUrl -and -not $NoTimestamp) {
            $args += @('/tr', $TimestampUrl, '/td', 'SHA256')
        }
        $args += $fullPath

        & $signTool @args
        if ($LASTEXITCODE -ne 0) {
            throw "signtool sign failed for $fullPath (exit $LASTEXITCODE)."
        }
    }

    $sig = Get-AuthenticodeSignature -LiteralPath $fullPath
    if (-not $sig.SignerCertificate) {
        throw "Signature missing SignerCertificate on $fullPath."
    }
    if ($sig.Status -eq 'NotSigned' -or $sig.Status -eq 'HashMismatch') {
        throw "Signature verification failed on $fullPath (status=$($sig.Status))."
    }
    if ($Thumbprint -and ($sig.SignerCertificate.Thumbprint -ine $Thumbprint)) {
        throw "Thumbprint mismatch on $fullPath (expected=$Thumbprint actual=$($sig.SignerCertificate.Thumbprint))."
    }
    if ($RequireTrustedChain) {
        if ($sig.Status -ne 'Valid') {
            throw "Trusted chain required, but $fullPath has status=$($sig.Status) ($($sig.StatusMessage))."
        }
        & $signTool verify /pa /v $fullPath | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "signtool verify /pa failed for $fullPath (exit $LASTEXITCODE)."
        }
    }

    $hash = (Get-FileHash -LiteralPath $fullPath -Algorithm SHA256).Hash
    $results += [PSCustomObject]@{
        File       = $fullPath
        Status     = [string]$sig.Status
        Subject    = $sig.SignerCertificate.Subject
        Thumbprint = $sig.SignerCertificate.Thumbprint
        SHA256     = $hash
    }
}

$results | Format-Table -AutoSize
