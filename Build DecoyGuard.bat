@echo off
setlocal
cd /d "%~dp0"
if not exist "source\Ui.cs" (
  echo Source files were not found. Extract the entire ZIP archive before running this script.
  if /i not "%~1"=="--build-only" pause
  exit /b 1
)
set "CSC=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if not exist "%CSC%" set "CSC=%WINDIR%\Microsoft.NET\Framework\v4.0.30319\csc.exe"
if not exist "%CSC%" (
  echo The .NET Framework C# compiler ^(csc.exe^) was not found on this machine.
  if /i not "%~1"=="--build-only" pause
  exit /b 1
)
echo Building DecoyGuard v3.4.2.0...
if exist DecoyGuard.exe del DecoyGuard.exe 2>nul
if exist DecoyGuard.exe (
  echo DecoyGuard.exe is currently running. Exit DecoyGuard from the system tray and try again.
  if /i not "%~1"=="--build-only" pause
  exit /b 1
)
"%CSC%" /nologo /warn:4 /optimize /target:winexe /platform:anycpu /win32manifest:source\app.manifest /win32icon:source\app.ico /out:DecoyGuard.exe /r:System.dll /r:System.Core.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll /r:System.Management.dll /r:System.Xml.dll /r:System.Runtime.Serialization.dll source\Logic.cs source\LogicSafe.cs source\Win.cs source\WinSafe.cs source\UpdateKey.cs source\Engine.cs source\Ui.cs
if errorlevel 1 (
  echo.
  echo Build failed. Review the compiler output above.
  if /i not "%~1"=="--build-only" pause
  exit /b 1
)
echo Build succeeded: %~dp0DecoyGuard.exe
if /i "%~1"=="--build-only" exit /b 0
echo Launching DecoyGuard...
start "" "%~dp0DecoyGuard.exe"
