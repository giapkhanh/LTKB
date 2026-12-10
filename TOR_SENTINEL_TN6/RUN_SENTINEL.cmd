@echo off
setlocal
cd /d "%~dp0"
set "PYTHONDONTWRITEBYTECODE=1"
set "PYTHONUTF8=1"
set "TEMP=%CD%\.tmp"
set "TMP=%TEMP%"
set "PIP_CACHE_DIR=%CD%\.pip-cache"
set "STREAMLIT_BROWSER_GATHER_USAGE_STATS=false"
if not exist "%TEMP%" mkdir "%TEMP%"
if not exist ".venv\Scripts\python.exe" python -m venv --system-site-packages .venv
if errorlevel 1 exit /b 1
".venv\Scripts\python.exe" -c "import streamlit,plotly,pandas,requests,socks" >nul 2>&1
if errorlevel 1 (
 ".venv\Scripts\python.exe" -m pip install --no-input -r requirements.txt
 if errorlevel 1 exit /b 1
)
".venv\Scripts\python.exe" -m streamlit run guard_app.py --server.address 127.0.0.1 --server.port 8501 --browser.gatherUsageStats false
