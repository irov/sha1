@echo off

set "PROJECT=sha1"
set "CONFIGURATION=%1"
set "SCRIPT_DIR=%~dp0"
set "PROJECT_ROOT=%SCRIPT_DIR%..\.."
set "SOLUTION_DIR=%PROJECT_ROOT%\solutions\%PROJECT%_msvc18_%CONFIGURATION%"
set "BUILD_DIR=%SOLUTION_DIR%"

if not exist "%BUILD_DIR%" (
    @call "%SCRIPT_DIR%make_solution.bat" %CONFIGURATION%
) else (
    if not exist "%BUILD_DIR%\CMakeCache.txt" (
        @call "%SCRIPT_DIR%make_solution.bat" %CONFIGURATION%
    )
)

@pushd "%BUILD_DIR%"
CMake --build . --config %CONFIGURATION% --target test_abc
if errorlevel 1 (
    @popd
    echo Build failed
    exit /b 1
)

@popd

REM Find test executable in bin directory
set "TEST_EXE="
for /d %%d in ("%PROJECT_ROOT%\bin\*") do (
    if exist "%%d\%CONFIGURATION%\test_abc.exe" (
        set "TEST_EXE=%%d\%CONFIGURATION%\test_abc.exe"
        goto :found
    )
)

:found
if defined TEST_EXE (
    echo Running test...
    "%TEST_EXE%"
    if errorlevel 1 (
        echo Test failed
        exit /b 1
    )
) else (
    echo Test executable not found in %PROJECT_ROOT%\bin\*\ %CONFIGURATION%\test_abc.exe
    exit /b 1
)
