param(
    [string]$Subject = 'CN=Mini Dev Works (Test Code Signing), O=Mini Dev Works',
    [int]$ValidYears = 2,
    [string]$ExportCerPath = '',
    [switch]$ForceNew
)

$ErrorActionPreference = 'Stop'

if ($ValidYears -lt 1 -or $ValidYears -gt 10) {
    throw "ValidYears must be between 1 and 10 (got $ValidYears)."
}

$now = Get-Date
$cert = $null
if (-not $ForceNew) {
    $cert = Get-ChildItem -Path 'Cert:\CurrentUser\My' -CodeSigningCert -ErrorAction SilentlyContinue |
        Where-Object { $_.Subject -eq $Subject -and $_.NotAfter -gt $now.AddDays(1) } |
        Sort-Object NotAfter -Descending |
        Select-Object -First 1
}

if (-not $cert) {
    $cert = New-SelfSignedCertificate `
        -Type CodeSigningCert `
        -Subject $Subject `
        -KeyAlgorithm RSA `
        -KeyLength 4096 `
        -HashAlgorithm SHA256 `
        -KeyUsage DigitalSignature `
        -CertStoreLocation 'Cert:\CurrentUser\My' `
        -NotAfter $now.AddYears($ValidYears) `
        -FriendlyName 'Netground Dev Code Signing (Mini Dev Works)'
    $statusLabel = 'CREATED'
} else {
    $statusLabel = 'REUSED'
}

if ($ExportCerPath) {
    $parent = Split-Path -Parent $ExportCerPath
    if ($parent -and -not (Test-Path $parent)) {
        New-Item -ItemType Directory -Force -Path $parent | Out-Null
    }
    Export-Certificate -Cert $cert -FilePath $ExportCerPath -Type CERT | Out-Null
}

Write-Output "Status:     $statusLabel"
Write-Output "Subject:    $($cert.Subject)"
Write-Output "Thumbprint: $($cert.Thumbprint)"
Write-Output "Expires:    $($cert.NotAfter.ToString('yyyy-MM-dd'))"
if ($ExportCerPath) {
    Write-Output "Public CER: $ExportCerPath"
}
Write-Warning 'Self-signed certificate is for local and closed-beta testing only. External Windows machines will still show SmartScreen warnings unless this public .cer is manually trusted or a commercial CA / Trusted Signing certificate is used.'
