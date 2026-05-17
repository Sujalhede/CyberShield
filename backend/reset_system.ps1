$port = 8000
Write-Host "--- CyberShield Total Reset ---" -ForegroundColor Cyan

# 1. Kill everything on port 8000
Write-Host "Clearing Port 8000..."
$proc = Get-NetTCPConnection -LocalPort $port -ErrorAction SilentlyContinue | Select-Object -ExpandProperty OwningProcess
if ($proc) {
    $proc | ForEach-Object { Stop-Process -Id $_ -Force -ErrorAction SilentlyContinue }
    Write-Host "Zombie processes cleared." -ForegroundColor Green
} else {
    Write-Host "Port 8000 is already clear."
}

# 2. Check for python processes in this folder
Write-Host "Cleaning up python sessions..."
Get-Process python -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue

Write-Host "--- READY ---" -ForegroundColor Cyan
Write-Host "You can now start the backend with:"
Write-Host "& '..\venv\Scripts\python.exe' -m uvicorn main:app --port 8000" -ForegroundColor Yellow
