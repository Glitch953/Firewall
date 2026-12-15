@echo off
rem pyfirewall demo (Windows)
rem Copyright (c) 2026 Ahmad Alhalawani - MIT License

cd /d "%~dp0"

echo === 1) run the example traffic through the example rules ===
pyfirewall.exe check -r rules.conf -t traffic.txt 2>nul

echo.
echo === 2) single packet tests ===
for %%P in (
    "in tcp 8.8.8.8:5000 10.0.0.5:443 S"
    "in tcp 8.8.8.8:5000 10.0.0.5:22 S"
    "in tcp 192.168.1.20:5000 10.0.0.5:22 S"
    "in tcp 203.0.113.9:4444 10.0.0.5:80 S"
) do (
    echo $ %%~P
    pyfirewall.exe test -r rules.conf %%P 2>nul
)

echo.
pause
