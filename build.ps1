$ErrorActionPreference = "Stop"

Write-Host "Building Wi-Flyly Release Binary..." -ForegroundColor Cyan
cargo build --release

$exe = "target\release\wiflyly.exe"
if (-Not (Test-Path $exe)) {
    throw "Build failed: $exe not found."
}

$sizeBytes = (Get-Item $exe).Length
$sizeMB = [math]::Round($sizeBytes / 1MB, 2)
Write-Host "Build succeeded: $exe ($sizeMB MB)" -ForegroundColor Green

if ($sizeMB -gt 12) {
    Write-Warning "Binary size ($sizeMB MB) exceeded target budget (5-9 MB)!"
}
