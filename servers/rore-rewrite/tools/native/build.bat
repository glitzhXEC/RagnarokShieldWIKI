@echo off
REM Build the native RoRe protocol library + CLI with MSVC.
setlocal
set "VCVARS=C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat"
if not exist "%VCVARS%" set "VCVARS=C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
if not exist "%VCVARS%" (
  echo vcvars64.bat not found; install Visual Studio C++ build tools
  exit /b 1
)
call "%VCVARS%" >nul
cd /d "%~dp0"
cl /nologo /O2 /W3 rore_proto.c rore_proto_cli.c /Fe:rore_proto.exe /link ws2_32.lib
del /q *.obj 2>nul
