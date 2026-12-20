@rem SPDX-License-Identifier: GPL-3.0-or-later
@echo off
chcp 65001 >nul
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0root_console.ps1"
