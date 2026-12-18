@echo off
chcp 65001 >nul
rem Установка зависимостей в виртуальное окружение .venv
cd /d "%~dp0"
python -m venv .venv || goto :err
call .venv\Scripts\activate.bat
python -m pip install --upgrade pip
python -m pip install -r requirements.txt || goto :err
python -m pip install -r requirements-siem.txt
echo.
echo Установка завершена. Запуск: run_gui.bat
pause
exit /b 0
:err
echo Ошибка установки. Проверьте, что установлен Python 3.11+ (python.org) и есть доступ к PyPI.
pause
exit /b 1
