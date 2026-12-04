@echo off
setlocal
cd /d "%~dp0"

set "PYTHON_EXE="
if exist "%LOCALAPPDATA%\Python\bin\python.exe" (
  "%LOCALAPPDATA%\Python\bin\python.exe" -c "import sys" >nul 2>&1
  if not errorlevel 1 set "PYTHON_EXE=%LOCALAPPDATA%\Python\bin\python.exe"
)
if not defined PYTHON_EXE (
  python -c "import sys" >nul 2>&1
  if not errorlevel 1 set "PYTHON_EXE=python"
)
if not defined PYTHON_EXE (
  py -c "import sys" >nul 2>&1
  if not errorlevel 1 set "PYTHON_EXE=py"
)
if not defined PYTHON_EXE (
  echo Python tidak ditemukan. Instal Python 3.11+ terlebih dahulu.
  pause
  exit /b 1
)

echo [1/4] Memeriksa paket Python...
"%PYTHON_EXE%" -c "import fastapi, uvicorn, pydantic, requests, psutil, dns, reportlab" >nul 2>&1
if errorlevel 1 (
  echo Menginstal paket Python yang belum tersedia...
  "%PYTHON_EXE%" -m pip install -r requirements.txt
  if errorlevel 1 (
    echo Gagal menginstal dependency Python.
    pause
    exit /b 1
  )
)

echo [2/4] Memeriksa paket dashboard React...
if not exist "frontend\node_modules" (
  cd frontend
  call npm install
  if errorlevel 1 (
    echo Gagal menginstal dependency frontend.
    pause
    exit /b 1
  )
  cd ..
)

echo [3/4] Menjalankan API, dashboard, dan agent lokal...
start "AI Security API" /d "%~dp0" cmd /k ""%PYTHON_EXE%" -m uvicorn backend.main:app --host 127.0.0.1 --port 8000"
start "AI Security Dashboard" /d "%~dp0frontend" cmd /k "npm run dev -- --host 127.0.0.1"
start "AI Security Agent" /d "%~dp0" cmd /k ""%PYTHON_EXE%" -m agent.main --interval 30 --api-url http://127.0.0.1:8000"

echo [4/4] Menunggu server siap...
set "READY=0"
for /l %%I in (1,1,25) do (
  powershell -NoProfile -Command "try { $a=(Invoke-WebRequest -UseBasicParsing -Uri 'http://127.0.0.1:8000/api/health' -TimeoutSec 1).StatusCode; $b=(Invoke-WebRequest -UseBasicParsing -Uri 'http://127.0.0.1:5173/' -TimeoutSec 1).StatusCode; if ($a -eq 200 -and $b -eq 200) { exit 0 } else { exit 1 } } catch { exit 1 }" >nul 2>&1
  if not errorlevel 1 (
    set "READY=1"
    goto dashboard_ready
  )
  timeout /t 1 /nobreak >nul
)

:dashboard_ready
if "%READY%"=="1" (
  start "" "http://127.0.0.1:5173"
) else (
  echo Server masih dalam proses awal. Periksa jendela "AI Security API" dan "AI Security Dashboard".
)

echo.
echo Dashboard : http://127.0.0.1:5173
echo API Docs  : http://127.0.0.1:8000/docs
echo.
pause
