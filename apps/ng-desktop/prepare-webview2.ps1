param([string]$Cabinet)

$ErrorActionPreference = 'Stop'
$version = '159.0.4402.78'
$name = "Microsoft.WebView2.FixedVersionRuntime.$version.x64"
$url = "https://msedge.sf.dl.delivery.mp.microsoft.com/filestreamingservice/files/bedba21e-005c-4139-81c2-3d01146d4940/$name.cab"
$expected = 'D54077F554CD2C9091184320396A4264DC21507C21C5985B487287AB9840682A'
$gen = Join-Path $PSScriptRoot 'gen'
$destination = Join-Path $gen 'WebView2'
New-Item -ItemType Directory -Force -Path $gen | Out-Null

if (-not $Cabinet) {
    $Cabinet = Join-Path $gen "$name.cab"
    if (-not (Test-Path -LiteralPath $Cabinet)) {
        $download = "$Cabinet.$PID.part"
        curl.exe --fail --location --retry 2 --output $download $url
        if ($LASTEXITCODE -ne 0) { throw 'WebView2 download failed' }
        if ((Get-FileHash -LiteralPath $download).Hash -ne $expected) {
            throw 'WebView2 download failed integrity verification'
        }
        Move-Item -LiteralPath $download -Destination $Cabinet
    }
}
if ((Get-FileHash -LiteralPath $Cabinet).Hash -ne $expected) {
    throw 'Unexpected WebView2 cabinet. Check the pinned version and SHA-256.'
}

$stage = Join-Path $gen "webview-stage-$PID"
New-Item -ItemType Directory -Path $stage | Out-Null
expand.exe $Cabinet '-F:*' $stage | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'WebView2 extraction failed' }
$runtime = Join-Path $stage $name
if (-not (Test-Path -LiteralPath (Join-Path $runtime 'msedgewebview2.exe'))) {
    throw 'The extracted x64 WebView2 runtime is incomplete'
}
if (Test-Path -LiteralPath $destination) {
    $existing = Get-Item -LiteralPath $destination -Force
    if ($existing.FullName -ne $destination -or $existing.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw 'Unexpected WebView2 output location'
    }
    Remove-Item -LiteralPath $destination -Recurse -Force
}
Move-Item -LiteralPath $runtime -Destination $destination
Remove-Item -LiteralPath $stage
Write-Output "Prepared WebView2 $version x64"
