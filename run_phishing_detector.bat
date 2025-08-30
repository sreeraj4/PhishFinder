@echo off
title Advanced Phishing URL Detection System
color 0A
echo.
echo ==========================================
echo   Advanced Phishing URL Detection System  
echo ==========================================
echo.
echo 🔐 Checking Python installation...

python --version >nul 2>&1
if %errorlevel% neq 0 (
    echo ❌ Python not found! Please install Python 3.8 or higher.
    echo 📥 Download from: https://python.org/downloads/
    pause
    exit /b 1
)

echo ✅ Python found!
echo.
echo 🔧 Checking dependencies...
pip show scikit-learn >nul 2>&1
if %errorlevel% neq 0 (
    echo ⚠️ Dependencies not installed. Installing now...
    pip install -r requirements.txt
    if %errorlevel% neq 0 (
        echo ❌ Failed to install dependencies!
        pause
        exit /b 1
    )
) else (
    echo ✅ Dependencies OK!
)

echo.
echo 🚀 Starting phishing detection application...
echo.

python phishing_detector.py

echo.
echo 🔒 Application closed.
echo Press any key to exit...
pause >nul
