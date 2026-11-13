@echo off
rem Builds and runs the ConvictionLAN out-of-game test (build.bat LAN first: it uses the built ASI as a
rem winsock-importing systemdetection.dll stand-in). Output: out\obj\LAN-tests.
setlocal
for %%I in ("%~dp0..\..\..") do set "ROOT=%%~fI"
set "ASI=%ROOT%\out\scripts\ConvictionLAN.asi"
if not exist "%ASI%" (
    echo %ASI% is missing: run build.bat LAN in %ROOT% first. 1>&2
    exit /b 2
)
call "%ROOT%\common\msvc.bat"
if errorlevel 1 exit /b 1
set "OBJ=%ROOT%\out\obj\LAN-tests"
if not exist "%OBJ%" mkdir "%OBJ%"
cl /nologo /std:c++17 /O1 /GS- /MT /W4 /EHs-c- /GR- /D_CRT_SECURE_NO_WARNINGS /D_WINSOCK_DEPRECATED_NO_WARNINGS ^
   /I"%ROOT%\common" "%~dp0lan_test.cpp" /Fo"%OBJ%\\" /Fe"%OBJ%\lan_test.exe" ^
   /link /MACHINE:X86 /INCREMENTAL:NO ws2_32.lib iphlpapi.lib kernel32.lib
if errorlevel 1 exit /b 1
"%OBJ%\lan_test.exe" "%ASI%"
