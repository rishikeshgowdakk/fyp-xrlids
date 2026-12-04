param(
    [Parameter(Position = 0)]
    [ValidateSet("dashboard", "dash", "web", "live", "verify", "check", "demo", "replay", "test", "help")]
    [string]$Command = "dashboard",

    [Parameter(Position = 1)]
    [int]$Port = 8000,

    [string]$Benchmark = "unified",
    [string]$Interface = ""
)

$ErrorActionPreference = "Stop"
$Dir = Split-Path -Parent $MyInvocation.MyCommand.Path
$Python = Join-Path $Dir ".venv\Scripts\python.exe"
$Pytest = Join-Path $Dir ".venv\Scripts\pytest.exe"

if (-not (Test-Path $Python)) {
    Write-Host "ERROR: Virtual environment not found at $Dir\.venv" -ForegroundColor Red
    Write-Host ""
    Write-Host "Set it up once in PowerShell:"
    Write-Host "  py -3 -m venv .venv"
    Write-Host "  .\.venv\Scripts\pip install -r requirements.txt"
    exit 1
}

function Test-IsAdmin {
    $currentPrincipal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    return $currentPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

switch ($Command) {
    { $_ -in "dashboard", "dash", "web" } {
        if (-not (Test-IsAdmin)) {
            Write-Host "[NOTE] Running without Administrator privileges." -ForegroundColor Yellow
            Write-Host "       For REAL live NIC packet sniffing on Windows, right-click PowerShell -> 'Run as Administrator'." -ForegroundColor Yellow
        }
        Write-Host "Starting XRL-IDARS Dashboard at http://127.0.0.1:$Port ..." -ForegroundColor Cyan
        & $Python (Join-Path $Dir "dashboard\server.py") $Port --benchmark $Benchmark
    }
    "live" {
        if (-not (Test-IsAdmin)) {
            Write-Host "[ERROR] Live NIC sniffing requires Administrator privileges on Windows." -ForegroundColor Red
            Write-Host "        Right-click PowerShell -> 'Run as Administrator', then run: .\run.ps1 live $Port" -ForegroundColor Yellow
            exit 1
        }
        $argsList = @((Join-Path $Dir "dashboard\server.py"), "$Port", "--live", "--benchmark", $Benchmark)
        if ($Interface -ne "") {
            $argsList += @("--iface", $Interface)
        }
        Write-Host "Starting XRL-IDARS LIVE NIC Dashboard at http://127.0.0.1:$Port ..." -ForegroundColor Green
        & $Python @argsList
    }
    { $_ -in "verify", "check" } {
        & $Python (Join-Path $Dir "scripts\verify_fresh_clone_exhibition.py")
    }
    { $_ -in "demo", "replay" } {
        & $Python (Join-Path $Dir "scripts\demo\run_replay_demo.py")
    }
    "test" {
        & $Pytest -q
    }
    "help" {
        Write-Host "Usage: .\run.ps1 [dashboard|live|verify|demo|test] [-Port 8000] [-Benchmark unified|cicids2017|cse2018] [-Interface 'Wi-Fi']"
    }
}
