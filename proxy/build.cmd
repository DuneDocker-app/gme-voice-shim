@echo off
rem Build the gmesdk.dll logging proxy and its smoke test (x64, MSVC).
rem Usage: build.cmd [exports-list]   (default: exports\gmesdk-2.5.11.0fa37e19.txt)
setlocal
cd /d "%~dp0"
set EXPORTS=%~1
if "%EXPORTS%"=="" set EXPORTS=exports\gmesdk-2.5.11.0fa37e19.txt

if defined VCToolsInstallDir goto :havevc
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
for /f "usebackq delims=" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VSROOT=%%i"
if not defined VSROOT (echo No Visual Studio with the x64 C++ tools found & exit /b 1)
call "%VSROOT%\VC\Auxiliary\Build\vcvars64.bat" >nul || exit /b 1
:havevc

if not exist third_party\opus\lib\opus.lib (echo libopus not built: run third_party\get-opus.ps1 first & exit /b 1)
if exist out rmdir /s /q out
mkdir out\gen out\obj out\bin || exit /b 1

python -I gen_thunks.py "%EXPORTS%" out\gen || exit /b 1
python -I gen_version.py out\gen || exit /b 1
rc /nologo /fo out\obj\version.res out\gen\version.rc || exit /b 1

ml64 /nologo /c /Fo out\obj\thunks.obj out\gen\thunks.asm || exit /b 1
cl /nologo /c /O2 /MT /W4 /WX /GS /guard:cf /Iout\gen /Ithird_party\opus\include /Fo:out\obj\ src\proxy.cpp src\overrides.cpp src\miccap.cpp src\relay.cpp || exit /b 1
link /nologo /DLL /GUARD:CF /DYNAMICBASE /HIGHENTROPYVA /DEF:out\gen\exports.def /OUT:out\bin\gmesdk.dll out\obj\proxy.obj out\obj\overrides.obj out\obj\miccap.obj out\obj\relay.obj out\obj\thunks.obj out\obj\version.res third_party\opus\lib\opus.lib kernel32.lib ole32.lib ws2_32.lib bcrypt.lib iphlpapi.lib || exit /b 1

cl /nologo /O2 /MT /W4 /LD /Fo:out\obj\ /Fe:out\bin\fake_real.dll tests\fake_real.cpp || exit /b 1
cl /nologo /O2 /MT /W4 /EHsc /Iout\gen /Fo:out\obj\ /Fe:out\bin\smoke.exe tests\smoke.cpp || exit /b 1
rem Links relay.obj directly; GmeProxy_Logf comes from proxy.obj.
cl /nologo /O2 /MT /W4 /WX /EHsc /Fo:out\obj\ /Fe:out\bin\hints_test.exe tests\hints_test.cpp out\obj\relay.obj out\obj\proxy.obj out\obj\overrides.obj out\obj\miccap.obj out\obj\thunks.obj third_party\opus\lib\opus.lib kernel32.lib ole32.lib ws2_32.lib bcrypt.lib iphlpapi.lib || exit /b 1

echo Built out\bin\gmesdk.dll
