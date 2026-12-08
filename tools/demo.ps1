# Run Second Shift on this computer with demo data, all in this one PowerShell window.
# From the repository folder:
#   powershell -ExecutionPolicy Bypass -File tools\demo.ps1 [-Update]
# Press Enter in this window to stop it. Delete the demo-data folder to start over.
# For looking around only: it runs without sign-in and trusts this computer.

param(
    [switch]$Update
)

$ErrorActionPreference = "Stop"
Set-Location (Split-Path -Parent $PSScriptRoot)
$python = Join-Path (Get-Location) ".venv\Scripts\python.exe"
$needsInstall = $Update.IsPresent
if (-not (Test-Path $python)) {
    Write-Host "Making the Python environment..."
    py -3.12 -m venv .venv
    $needsInstall = $true
}
if ($needsInstall) {
    Write-Host "Installing Second Shift (the first time takes a minute or two)..."
    # The agent factory runs on the Second Shift runtime, which is installed from its own folder first.
    & $python -m pip install --quiet --disable-pip-version-check -e ".\runtime[office]" -e .
    if ($LASTEXITCODE -ne 0) { throw "Installing Second Shift failed. The lines above say why." }
}

$data = Join-Path (Get-Location) "demo-data"
$fresh = -not (Test-Path (Join-Path $data "external_agents.json"))
New-Item -ItemType Directory -Force $data | Out-Null
$env:MAVERICK_HOME = $data
$env:MAVERICK_CONFIG = Join-Path $data "config.toml"
$env:MAVERICK_EXTERNAL_AGENTS = "1"
$env:MAVERICK_ENCRYPT_AT_REST = "0"

Write-Host "Starting Second Shift..."
$app = Start-Process -FilePath $python -NoNewWindow -PassThru `
    -ArgumentList "-m", "maverick_dashboard.app", "--host", "127.0.0.1", "--port", "8000" `
    -RedirectStandardOutput (Join-Path $data "app.log") `
    -RedirectStandardError (Join-Path $data "app-errors.log")
try {
    $ready = $false
    for ($i = 0; $i -lt 90 -and -not $ready; $i++) {
        try {
            Invoke-WebRequest "http://127.0.0.1:8000/livez" -UseBasicParsing -TimeoutSec 2 | Out-Null
            $ready = $true
        } catch {
            if ($app.HasExited) { break }
            Start-Sleep -Seconds 1
        }
    }
    if (-not $ready) {
        Get-Content (Join-Path $data "app-errors.log") -Tail 30
        throw "Second Shift did not start. The lines above say why."
    }
    if ($fresh) {
        Write-Host "Loading the demo data..."
        & $python -m tools.demo_seed http://127.0.0.1:8000
    }
    Start-Process "http://127.0.0.1:8000"
    Write-Host ""
    Write-Host "Second Shift is running at http://127.0.0.1:8000 (your browser should have opened it)."
    Read-Host "Press Enter here to stop it"
} finally {
    if (-not $app.HasExited) { Stop-Process -Id $app.Id }
    Write-Host "Second Shift stopped."
}
