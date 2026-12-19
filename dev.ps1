# Start of a work session. Run from the project root with a leading dot (dot-sourcing):
#     cd "D:\Sem 6 project\Cybecage"
#     Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass     # once per PowerShell window
#     . .\dev.ps1
# Sets temp/cache folders to D: (C: is nearly full) and activates the project venv.
New-Item -ItemType Directory -Force D:\tmp, D:\pip-cache, D:\hf-cache | Out-Null
$env:TEMP = "D:\tmp"; $env:TMP = "D:\tmp"
$env:PIP_CACHE_DIR = "D:\pip-cache"; $env:HF_HOME = "D:\hf-cache"
.\.venv\Scripts\Activate.ps1
Write-Host "Ready. Label Studio: docker start label-studio  ->  http://localhost:8081"
