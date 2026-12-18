@echo off
chcp 65001 >nul
cd /d "%~dp0"
set PY=python
if exist .venv\Scripts\python.exe set PY=.venv\Scripts\python.exe
rem Полный цикл на синтетических данных: генерация, модель, фильтры, правила, проверка, экспорт, отчёт.
%PY% -m apprulegen demo-run --dir demo
echo.
echo Проект демонстрации: demo\demo.db (пользователь admin, пароль demo-password)
echo Отчёт: demo\report.html
pause
