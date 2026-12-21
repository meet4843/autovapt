<#
.SYNOPSIS
  Download the latest Nuclei release for Windows into .tools\nuclei\bin and print the path.
#>
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
$root = Split-Path -Parent $PSScriptRoot
$dest = Join-Path $root ".tools\nuclei"
New-Item -ItemType Directory -Force -Path $dest | Out-Null

Write-Host "==> Fetching latest Nuclei release metadata..."
$api = "https://api.github.com/repos/projectdiscovery/nuclei/releases/latest"
$rel = Invoke-RestMethod -Uri $api -Headers @{ "User-Agent" = "autovapt-setup" }
$asset = $rel.assets | Where-Object { $_.name -match "windows_amd64\.zip$" } | Select-Object -First 1
if (-not $asset) { throw "Could not find a Windows amd64 Nuclei asset." }

$zip = Join-Path $dest $asset.name
Write-Host "==> Downloading $($asset.name)"
Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $zip -Headers @{ "User-Agent" = "autovapt-setup" }
Expand-Archive -Force -Path $zip -DestinationPath (Join-Path $dest "bin")

$nuclei = Join-Path $dest "bin\nuclei.exe"
if (Test-Path $nuclei) {
    Write-Host "    Nuclei installed: $nuclei" -ForegroundColor Green
    Write-Host "    Tip: add it to PATH, or pass --nuclei-path `"$nuclei`" to autovapt."
} else {
    throw "Nuclei extraction failed."
}
