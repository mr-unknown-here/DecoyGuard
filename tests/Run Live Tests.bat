@echo off
rem For throwaway build machines only. It changes system settings and is refused unless DG_LIVE_TEST=1.
setlocal
cd /d "%~dp0.."
if not "%DG_LIVE_TEST%"=="1" (
  echo Live tests change system settings, so they only run on build machines.
  exit /b 1
)
set "CSC=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
set "OUT=%TEMP%\DecoyGuardLive_%RANDOM%.exe"
"%CSC%" /nologo /target:exe /platform:anycpu /out:"%OUT%" /r:System.dll /r:System.Core.dll /r:System.Management.dll /r:System.Xml.dll /r:System.Runtime.Serialization.dll source\Logic.cs source\LogicSafe.cs source\Win.cs source\WinSafe.cs source\UpdateKey.cs source\Engine.cs tests\LiveTests.cs
if errorlevel 1 exit /b 1
"%OUT%"
set "RC=%ERRORLEVEL%"
del "%OUT%" 2>nul
exit /b %RC%
