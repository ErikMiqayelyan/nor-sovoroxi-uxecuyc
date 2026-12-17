@echo off
chcp 65001 >nul
cd /d "%~dp0"
where node >nul 2>nul || (echo Node.js-ը տեղադրված չէ։ Ներբեռնիր՝ https://nodejs.org && pause && exit /b)
set /p ADMIN_PASSWORD=Ադմինի գաղտնաբառը (ստեղծիր քոնը):
start "" http://127.0.0.1:4173/admin.html
node server.js
pause
