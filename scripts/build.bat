@echo off
cd /d "%~dp0"
call "C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars32.bat" >nul
cl /nologo /MT /O2 /LD "%~dp0..\src\xlivelite.cpp" /Fe:"%~dp0xlive.dll" /link /DEF:"%~dp0..\src\xlive.def" ws2_32.lib user32.lib kernel32.lib ole32.lib gdiplus.lib uuid.lib winhttp.lib bcrypt.lib shell32.lib advapi32.lib
echo build exit code %ERRORLEVEL%
