@echo off
setlocal
set CSC=C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe
set WPF=C:\Windows\Microsoft.NET\Framework64\v4.0.30319\WPF
"%CSC%" /nologo /target:winexe /optimize+ /platform:anycpu /out:DarkSoulsCoop.exe ^
  /reference:"%WPF%\PresentationCore.dll" ^
  /reference:"%WPF%\PresentationFramework.dll" ^
  /reference:"%WPF%\WindowsBase.dll" ^
  /reference:System.Xaml.dll ^
  /reference:System.Drawing.dll ^
  DarkSoulsCoopLauncher.cs
set EC=%ERRORLEVEL%
echo launcher build exit code %EC%
exit /b %EC%
