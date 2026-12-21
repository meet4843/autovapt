<#
.SYNOPSIS
  AutoVAPT setup for Windows: creates a venv, installs dependencies, installs Nuclei.
.EXAMPLE
  .\scripts\setup.ps1
#>
param(
    [switch]$SkipNuclei,
    [string]$Python = "python"
)
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
Write-Host "==> AutoVAPT setup (Windows)" -ForegroundColor Cyan

# --- Python check ---
try { $ver = & $Python --version 2>&1 } catch { throw "Python not found. Install Python 3.9+ from python.org." }
Write-Host "    Found $ver"

# --- venv ---
if (-not (Test-Path ".venv")) {
    Write-Host "==> Creating virtual environment (.venv)"
    & $Python -m venv .venv
}
$py = Join-Path $root ".venv\Scripts\python.exe"

# --- dependencies ---
Write-Host "==> Installing Python dependencies"
& $py -m pip install --upgrade pip | Out-Null
& $py -m pip install -r requirements.txt
& $py -m pip install -e . | Out-Null
Write-Host "    Dependencies installed." -ForegroundColor Green

# --- Nuclei ---
if (-not $SkipNuclei) {
    $existing = Get-Command nuclei -ErrorAction SilentlyContinue
    if ($existing) {
        Write-Host "    Nuclei already on PATH: $($existing.Source)"
    } else {
        Write-Host "==> Installing Nuclei"
        & "$PSScriptRoot\install_tools.ps1"
    }
}

Write-Host ""
Write-Host "==> Setup complete." -ForegroundColor Green
Write-Host "Run a scan with:"
Write-Host "    .\.venv\Scripts\autovapt.exe https://your-authorized-target --i-am-authorized" -ForegroundColor Yellow
Write-Host "Or try the bundled lab:"
Write-Host "    .\.venv\Scripts\python.exe labs\vulnerable_app.py --port 5000"
Write-Host "    .\.venv\Scripts\autovapt.exe http://127.0.0.1:5000 --i-am-authorized"
