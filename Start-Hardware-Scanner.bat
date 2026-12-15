@echo off
rem Copyright (c) 2026 nn8t. All rights reserved.
title nn8t // HARDWARE SCANNER
:: Launcher: asks for admin rights (needed for disk health, TPM, firmware), then opens the scanner
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell -NoProfile -Command "Start-Process -FilePath \"%~f0\" -Verb RunAs"
    exit /b
)
color 0F
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Hardware-Scanner.ps1"
