<#
.SYNOPSIS
  Automated Windows installer for GatedAgent (Python virtualenv + optional `gatedagent init` + `doctor`).
#>
[CmdletBinding()]
param(
  [string]$Prefix = "$env:LOCALAPPDATA\gatedagent",
  [string]$InitDir = "",
  [string]$Domain = "approve.example.com",
  [string]$Admin = "admin",
  [int]$Peers = 1,
  [int]$Hubs = 1
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path

Write-Host "==> Checking Python >= 3.11"
python -c "import sys; assert sys.version_info >= (3, 11), f'Python >=3.11 required, found {sys.version}'"
if ($LASTEXITCODE -ne 0) { throw "GatedAgent installation failed with exit code $LASTEXITCODE" }

Write-Host "==> Creating virtual environment at $Prefix\venv"
New-Item -ItemType Directory -Force -Path $Prefix | Out-Null
python -m venv "$Prefix\venv"
if ($LASTEXITCODE -ne 0) { throw "GatedAgent installation failed with exit code $LASTEXITCODE" }

$VenvPython = "$Prefix\venv\Scripts\python.exe"
$Cli = "$Prefix\venv\Scripts\gatedagent.exe"

& $VenvPython -m pip install --upgrade pip | Out-Null
if ($LASTEXITCODE -ne 0) { throw "GatedAgent installation failed with exit code $LASTEXITCODE" }
& $VenvPython -m pip install $RepoRoot | Out-Null
if ($LASTEXITCODE -ne 0) { throw "GatedAgent installation failed with exit code $LASTEXITCODE" }

if ($InitDir) {
  Write-Host "==> Generating deployment bundle in $InitDir"
  & $Cli init --out $InitDir --domain $Domain --admin $Admin --peers $Peers --hubs $Hubs
  if ($LASTEXITCODE -ne 0) { throw "GatedAgent installation failed with exit code $LASTEXITCODE" }
  & $Cli doctor --dir $InitDir
  if ($LASTEXITCODE -ne 0) { throw "GatedAgent doctor failed with exit code $LASTEXITCODE" }
} else {
  & $Cli doctor
  if ($LASTEXITCODE -ne 0) { throw "GatedAgent doctor failed with exit code $LASTEXITCODE" }
}

Write-Host "==> Installed! Binaries are in: $Prefix\venv\Scripts"
