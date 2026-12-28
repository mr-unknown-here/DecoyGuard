@echo off
setlocal
cd /d "%~dp0"
set "CSC=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if not exist "%CSC%" set "CSC=%WINDIR%\Microsoft.NET\Framework\v4.0.30319\csc.exe"
if not exist "%CSC%" (
  echo The .NET Framework C# compiler ^(csc.exe^) was not found.
  exit /b 1
)
set "OUT=%TEMP%\DecoyGuardTests_%RANDOM%.exe"
echo Compiling DecoyGuard tests...
"%CSC%" /nologo /warn:4 /target:exe /platform:anycpu /out:"%OUT%" /r:System.dll /r:System.Core.dll /r:System.Management.dll /r:System.Xml.dll /r:System.Runtime.Serialization.dll source\Logic.cs source\LogicSafe.cs source\Win.cs source\WinSafe.cs source\UpdateKey.cs tests\LogicTests.cs
if errorlevel 1 (
  echo Test compilation failed.
  exit /b 1
)
echo Running tests...
"%OUT%"
set "RC=%ERRORLEVEL%"
del "%OUT%" 2>nul
exit /b %RC%
