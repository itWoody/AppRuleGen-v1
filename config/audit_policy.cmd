@echo off
rem Политика аудита Windows для СЗИ AppRuleGen (выполнить от имени администратора).
rem События: 4624/4625/4648 (вход), 4672 (особые привилегии), 4698 (создание задания),
rem 4720 (создание учётной записи), 4732 (изменение группы). 7045 (служба) регистрируется в журнале System.
chcp 65001 >nul
auditpol /set /subcategory:{0CCE9215-69AE-11D9-BED3-505054503030} /success:enable /failure:enable
auditpol /set /subcategory:{0CCE921B-69AE-11D9-BED3-505054503030} /success:enable
auditpol /set /subcategory:{0CCE922B-69AE-11D9-BED3-505054503030} /success:enable
auditpol /set /subcategory:{0CCE9227-69AE-11D9-BED3-505054503030} /success:enable
auditpol /set /subcategory:{0CCE9235-69AE-11D9-BED3-505054503030} /success:enable /failure:enable
auditpol /set /subcategory:{0CCE9237-69AE-11D9-BED3-505054503030} /success:enable
rem Увеличение размера журналов (256 МБ)
wevtutil sl Security /ms:268435456
wevtutil sl Microsoft-Windows-Sysmon/Operational /ms:268435456
echo Готово. Проверка: auditpol /get /category:*
