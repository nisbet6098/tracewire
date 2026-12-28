# Builds Tracewire for release:
#   1. dist\Tracewire\Tracewire.exe            (PyInstaller, from packaging\tracewire.spec)
#   2. dist\installer\Tracewire-Setup-X.Y.Z.exe (Inno Setup 6, from packaging\Tracewire.iss)
# Run from the project folder:  powershell -ExecutionPolicy Bypass -File .\build.ps1
# Quit Tracewire from the tray first. Nothing outside this project folder is changed.

$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

$python = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $python)) { throw "The project's .venv was not found next to build.ps1." }

$version = (Select-String -Path "tracewire\__init__.py" -Pattern '__version__ = "([^"]+)"').Matches[0].Groups[1].Value
Write-Host "Building Tracewire $version" -ForegroundColor Green

Write-Host "`n[1/3] PyInstaller (into the project's .venv only)" -ForegroundColor Green
& $python -m pip install --upgrade --quiet pyinstaller
if ($LASTEXITCODE) { throw "Installing PyInstaller failed." }

Write-Host "`n[2/3] Tracewire.exe" -ForegroundColor Green
& $python -m PyInstaller --noconfirm --clean --distpath dist --workpath build packaging\tracewire.spec
if ($LASTEXITCODE) { throw "PyInstaller failed: see the messages above." }
if (-not (Test-Path "dist\Tracewire\Tracewire.exe")) { throw "dist\Tracewire\Tracewire.exe was not made." }

Write-Host "`n[3/3] Installer" -ForegroundColor Green
$iscc = @("${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
          "$env:ProgramFiles\Inno Setup 6\ISCC.exe",
          "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $iscc) { throw "Inno Setup 6 is not installed. Install it with:  winget install --id JRSoftware.InnoSetup -e" }
& $iscc "/DMyAppVersion=$version" "packaging\Tracewire.iss"
if ($LASTEXITCODE) { throw "Inno Setup failed: see the messages above." }

$setup = Get-Item "dist\installer\Tracewire-Setup-$version.exe"
$hash = (Get-FileHash $setup.FullName -Algorithm SHA256).Hash
Write-Host "`nDone: $($setup.FullName)  ($([math]::Round($setup.Length / 1MB, 1)) MB)" -ForegroundColor Green
Write-Host "SHA-256: $hash"
