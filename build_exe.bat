@echo off
chcp 65001 >nul
rem Сборка исполняемого файла (PyInstaller). Результат: dist\AppRuleGen\AppRuleGen.exe
cd /d "%~dp0"
set PY=python
if exist .venv\Scripts\python.exe set PY=.venv\Scripts\python.exe
%PY% -m pip install pyinstaller
%PY% -m PyInstaller --noconfirm --name AppRuleGen --windowed ^
  --add-data "apprulegen\data;apprulegen\data" ^
  --collect-submodules sigma ^
  --hidden-import win32evtlog --hidden-import win32event ^
  AppRuleGen.pyw
echo Контрольная сумма:
certutil -hashfile dist\AppRuleGen\AppRuleGen.exe SHA256
pause
