@echo off
rem Builds WiFiSplit.exe (the tray app) and WiFiSplitTest.exe (diagnostics) using the
rem C# compiler that ships with Windows. No Visual Studio, SDK or downloads needed.
setlocal
set CSC=%SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\csc.exe
if not exist "%CSC%" set CSC=%SystemRoot%\Microsoft.NET\Framework\v4.0.30319\csc.exe
if not exist "%CSC%" (
    echo Could not find the .NET Framework 4.x C# compiler.
    echo Install .NET Framework 4.8 from Windows Update and try again.
    exit /b 1
)
"%CSC%" /nologo /target:exe    /platform:anycpu /optimize+ /define:CONSOLE /out:WiFiSplitTest.exe /r:System.dll /r:System.Core.dll Program.cs || exit /b 1
"%CSC%" /nologo /target:winexe /platform:anycpu /optimize+ /out:WiFiSplit.exe /r:System.dll /r:System.Core.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll Program.cs || exit /b 1
echo Built: WiFiSplit.exe, WiFiSplitTest.exe
echo Next: right-click install.cmd and choose "Run as administrator".
