@echo off
setlocal
pushd "%~dp0"
where cl >nul 2>nul
if errorlevel 1 (
  echo MSVC compiler not found. Open an x64 Native Tools Command Prompt for Visual Studio and run this file again.
  popd
  exit /b 1
)
cl /nologo /std:c++17 /O2 /EHsc /W4 /utf-8 /permissive- hashbreaker_core.cpp opencl_backend.cpp /link bcrypt.lib /OUT:hashbreaker-core.new.exe
set "HASHBREAKER_BUILD_STATUS=%errorlevel%"
if exist "hashbreaker_core.obj" del /q "hashbreaker_core.obj"
if exist "opencl_backend.obj" del /q "opencl_backend.obj"
if not "%HASHBREAKER_BUILD_STATUS%"=="0" (
  if exist "hashbreaker-core.new.exe" del /q "hashbreaker-core.new.exe"
  popd
  exit /b %HASHBREAKER_BUILD_STATUS%
)
move /y "hashbreaker-core.new.exe" "hashbreaker-core.exe" >nul
if errorlevel 1 (
  echo Close HashBreaker and run the build again.
  popd
  exit /b 1
)
echo Built hashbreaker-core.exe with OpenCL GPU kernels.
popd
endlocal
