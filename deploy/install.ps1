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

Write-Host "==> Creating virtual environment at $Prefix\venv"
New-Item -ItemType Directory -Force -Path $Prefix | Out-Null
python -m venv "$Prefix\venv"

$Pip = "$Prefix\venv\Scripts\pip.exe"
$Cli = "$Prefix\venv\Scripts\gatedagent.exe"

& $Pip install --upgrade pip | Out-Null
& $Pip install $RepoRoot | Out-Null

if ($InitDir) {
  Write-Host "==> Generating deployment bundle in $InitDir"
  & $Cli init --out $InitDir --domain $Domain --admin $Admin --peers $Peers --hubs $Hubs
  & $Cli doctor --dir $InitDir
} else {
  & $Cli doctor
}

Write-Host "==> Installed! Binaries are in: $Prefix\venv\Scripts"
