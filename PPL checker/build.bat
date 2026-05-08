@echo off
setlocal

echo [*] Checking for MSVC environment (cl.exe)...

:: Check if cl.exe is already available in current PATH
where cl >nul 2>nul
if %ERRORLEVEL% == 0 goto BUILD

:: Use vswhere.exe to locate Visual Studio dynamically
echo [*] cl.exe not found in PATH, using vswhere.exe to locate Visual Studio...

set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" (
    set "VSWHERE=%ProgramFiles%\Microsoft Visual Studio\Installer\vswhere.exe"
)

if not exist "%VSWHERE%" (
    echo [!] vswhere.exe not found. Cannot locate Visual Studio automatically.
    echo [!] Please open "x64 Native Tools Command Prompt for VS" to run this build script.
    exit /b 1
)

for /f "usebackq tokens=*" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do (
    set "VS_PATH=%%i"
)

if "%VS_PATH%"=="" (
    echo [!] Could not find a valid Visual Studio installation with C++ tools.
    exit /b 1
)

set "VCVARS_PATH=%VS_PATH%\VC\Auxiliary\Build\vcvars64.bat"
if not exist "%VCVARS_PATH%" (
    echo [!] Found VS at %VS_PATH% but vcvars64.bat is missing.
    exit /b 1
)

echo [*] Found Visual Studio at: %VS_PATH%
echo [*] Initializing x64 environment...
call "%VCVARS_PATH%" >nul


:BUILD
echo.
echo [*] Compiling PPL_Checker.c (x64) ...
cl.exe /nologo /W3 /O2 /MT PPL_Checker.c /link /MACHINE:X64 /SUBSYSTEM:CONSOLE advapi32.lib
if %ERRORLEVEL% == 0 (
    echo.
    echo [+] Build Successful: PPL_Checker.exe
    echo [+] Tip: Right-click PPL_Checker.exe and run as Administrator for the best output.
) else (
    echo.
    echo [-] Build Failed.
)

endlocal
pause
