@echo off
SET THEFILE=D:\工具\yeshenCE\Hello Engine\bin\yeshen-x86_64-SSE4-AVX2.exe
echo Linking %THEFILE%
D:\english_path_tools\lazarus\fpc\3.2.2\bin\i386-win32\x86_64-win64-ld.exe -b pei-x86-64  --gc-sections  -s --subsystem windows --entry=_WinMainCRTStartup  --image-base=0x0000000000400000  -o "D:\工具\yeshenCE\Hello Engine\bin\yeshen-x86_64-SSE4-AVX2.exe" "D:\工具\yeshenCE\Hello Engine\bin\link19192.res"
if errorlevel 1 goto linkend
goto end
:asmend
echo An error occurred while assembling %THEFILE%
goto end
:linkend
echo An error occurred while linking %THEFILE%
:end
