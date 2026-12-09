# Run from D:\Sem 6 project\Cybecage in PowerShell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
git init 2>$null
Write-Host "Done. Next: python -m collectors.kev ; python -m collectors.osv"
