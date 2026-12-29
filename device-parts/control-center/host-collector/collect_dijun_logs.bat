@echo off
setlocal EnableExtensions EnableDelayedExpansion

rem SPDX-License-Identifier: Apache-2.0
rem collect_dijun_logs.bat - Windows Offline Diagnostic Log Collector & Auto-Sanitizer
rem for Xiaomi 15S Pro (dijun / HarmonyOS NEXT & PaeoniaOS Recovery).
rem Strictly 7-bit ASCII, CRLF, no UTF-8 BOM, no UTF-8 codepage switch.
rem Full Chinese documentation is provided in README.md in the same folder.

set "VERSION=2.0.0"
set "SCRIPT_DIR=%~dp0"
if "%SCRIPT_DIR:~-1%"=="\" set "SCRIPT_DIR=%SCRIPT_DIR:~0,-1%"
set "SANITIZER_PY=%SCRIPT_DIR%\sanitize_dijun_logs.py"
set "TEMPLATE_TXT=%SCRIPT_DIR%\FEEDBACK-TEMPLATE.txt"

set "MODE="
set "FORMAT=zip"
set "OUT_DIR=%CD%\dijun-logs-out"
set "TARGET="
set "COM_PORT="
set "HDC_EXE=%HDC_BIN%"
set "NO_PAUSE=0"
set "PREFER_SERIAL=0"
set "EXIT_CODE=0"

:parse_args
if "%~1"=="" goto :after_args
if /I "%~1"=="--mode" (
    if "%~2"=="" (
        echo [ERROR] --mode requires an argument
        set "EXIT_CODE=2"
        goto :finish
    )
    set "MODE=%~2"
    shift
    shift
    goto :parse_args
)
if /I "%~1"=="--format" (
    if "%~2"=="" (
        echo [ERROR] --format requires an argument
        set "EXIT_CODE=2"
        goto :finish
    )
    set "FORMAT=%~2"
    shift
    shift
    goto :parse_args
)
if /I "%~1"=="--out-dir" (
    if "%~2"=="" (
        echo [ERROR] --out-dir requires an argument
        set "EXIT_CODE=2"
        goto :finish
    )
    set "OUT_DIR=%~2"
    shift
    shift
    goto :parse_args
)
if /I "%~1"=="--target" (
    if "%~2"=="" (
        echo [ERROR] --target requires an argument
        set "EXIT_CODE=2"
        goto :finish
    )
    set "TARGET=%~2"
    shift
    shift
    goto :parse_args
)
if /I "%~1"=="--port" (
    if "%~2"=="" (
        echo [ERROR] --port requires an argument
        set "EXIT_CODE=2"
        goto :finish
    )
    set "COM_PORT=%~2"
    shift
    shift
    goto :parse_args
)
if /I "%~1"=="--hdc" (
    if "%~2"=="" (
        echo [ERROR] --hdc requires an argument
        set "EXIT_CODE=2"
        goto :finish
    )
    set "HDC_EXE=%~2"
    shift
    shift
    goto :parse_args
)
if /I "%~1"=="--prefer-serial" (
    set "PREFER_SERIAL=1"
    shift
    goto :parse_args
)
if /I "%~1"=="--no-pause" (
    set "NO_PAUSE=1"
    shift
    goto :parse_args
)
if /I "%~1"=="--version" (
    echo collect_dijun_logs.bat %VERSION%
    set "NO_PAUSE=1"
    goto :finish
)
if /I "%~1"=="-h" goto :show_help
if /I "%~1"=="--help" goto :show_help
echo [ERROR] Unknown option: %~1
set "EXIT_CODE=2"
goto :show_help

:show_help
echo Usage: collect_dijun_logs.bat [options]
echo   --mode minimal^|full^|recovery   Collection mode (interactive prompt if omitted)
echo   --format zip^|tar.gz            Output archive format (default: zip)
echo   --out-dir "DIR"                Output directory (default: .\dijun-logs-out)
echo   --target ^<ID^>                  Explicit hdc -t target ID
echo   --port COMx                    Explicit 12D1:5000 ACM COM port
echo   --hdc "PATH"                   Explicit path to hdc.exe
echo   --prefer-serial                Prefer ACM serial in recovery mode
echo   --no-pause                     Do not pause on exit
if "%EXIT_CODE%"=="0" set "NO_PAUSE=1"
goto :finish

:after_args
if "%OUT_DIR:~-1%"=="\" set "OUT_DIR=%OUT_DIR:~0,-1%"
if not defined MODE (
    echo ============================================================
    echo  PaeoniaOS / dijun Offline Log Collector (Windows)
    echo  See README.md for full Chinese usage instructions.
    echo ============================================================
    echo  1. minimal  - Normal boot, daily feedback recommended
    echo  2. full     - Normal boot, full logs and subsystem states
    echo  3. recovery - Device in PaeoniaOS Recovery mode
    echo.
    set /p "PICK=Select mode [1/2/3, default 1]: "
    if "!PICK!"=="2" (
        set "MODE=full"
    ) else if "!PICK!"=="3" (
        set "MODE=recovery"
    ) else (
        set "MODE=minimal"
    )
)

if /I not "%MODE%"=="minimal" if /I not "%MODE%"=="full" if /I not "%MODE%"=="recovery" (
    echo [ERROR] --mode must be minimal, full, or recovery
    set "EXIT_CODE=2"
    goto :finish
)
if /I not "%FORMAT%"=="zip" if /I not "%FORMAT%"=="tar.gz" (
    echo [ERROR] --format must be zip or tar.gz
    set "EXIT_CODE=2"
    goto :finish
)

rem === Locate Python 3.8+ (required for mandatory pure-local sanitization) ===
set "PY_CMD="
where py >nul 2>&1 && (
    py -3 -c "import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)" >nul 2>&1 && set "PY_CMD=py -3"
)
if not defined PY_CMD (
    where python >nul 2>&1 && (
        python -c "import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)" >nul 2>&1 && set "PY_CMD=python"
    )
)
if not defined PY_CMD (
    where python3 >nul 2>&1 && (
        python3 -c "import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)" >nul 2>&1 && set "PY_CMD=python3"
    )
)
if not defined PY_CMD (
    echo [ERROR] Python 3.8+ is required for mandatory local privacy sanitization.
    echo Please install Python 3 from https://www.python.org/downloads/ and retry.
    set "EXIT_CODE=1"
    goto :finish
)
if not exist "%SANITIZER_PY%" (
    echo [ERROR] Missing sanitizer engine: "%SANITIZER_PY%"
    set "EXIT_CODE=1"
    goto :finish
)

rem === Create output and temporary staging directories ===
if not exist "%OUT_DIR%" mkdir "%OUT_DIR%"
set "TS="
%PY_CMD% -B "%SANITIZER_PY%" --helper utc-ts > "%OUT_DIR%\.dijun_ts.tmp" 2>nul
if exist "%OUT_DIR%\.dijun_ts.tmp" (
    set /p "TS="<"%OUT_DIR%\.dijun_ts.tmp"
    del /Q "%OUT_DIR%\.dijun_ts.tmp" >nul 2>&1
)
if not defined TS set "TS=00000000_000000"
set "STAGE_ROOT=%OUT_DIR%\.dijun_stage_%TS%_%RANDOM%"
set "RAW_DIR=%STAGE_ROOT%\raw"
set "SAN_DIR=%STAGE_ROOT%\sanitized"
mkdir "%RAW_DIR%" >nul 2>&1
mkdir "%SAN_DIR%" >nul 2>&1

rem === Auto-detect hdc.exe ===
if defined HDC_EXE (
    if not exist "%HDC_EXE%" (
        set "HDC_RESOLVED="
        for /f "usebackq delims=" %%H in (`where "%HDC_EXE%" 2^>nul`) do (
            if not defined HDC_RESOLVED set "HDC_RESOLVED=%%H"
        )
        set "HDC_EXE=!HDC_RESOLVED!"
    )
)
if not defined HDC_EXE if exist "%SCRIPT_DIR%\hdc.exe" set "HDC_EXE=%SCRIPT_DIR%\hdc.exe"
if not defined HDC_EXE (
    for /f "usebackq delims=" %%H in (`where hdc.exe 2^>nul`) do (
        if not defined HDC_EXE set "HDC_EXE=%%H"
    )
)
if not defined HDC_EXE if exist "%LOCALAPPDATA%\OpenHarmony\Sdk\toolchains\hdc.exe" set "HDC_EXE=%LOCALAPPDATA%\OpenHarmony\Sdk\toolchains\hdc.exe"
if not defined HDC_EXE if exist "%ProgramFiles%\Huawei\DevEco Studio\sdk\default\openharmony\toolchains\hdc.exe" set "HDC_EXE=%ProgramFiles%\Huawei\DevEco Studio\sdk\default\openharmony\toolchains\hdc.exe"

rem === Probe online HDC target ===
if not defined TARGET if defined HDC_EXE (
    "%HDC_EXE%" list targets > "%STAGE_ROOT%\hdc_targets.txt" 2>&1
    %PY_CMD% -B "%SANITIZER_PY%" --helper pick-target "%STAGE_ROOT%\hdc_targets.txt" > "%STAGE_ROOT%\hdc_picked.txt" 2>nul
    if not errorlevel 1 set /p "TARGET="<"%STAGE_ROOT%\hdc_picked.txt"
)

rem === Auto-detect USB VID_12D1 PID_5000 / PID_5001 COM port ===
if not defined COM_PORT (
    %PY_CMD% -B "%SANITIZER_PY%" --helper win-detect-com "%STAGE_ROOT%\com_port.txt" >nul 2>&1
    if exist "%STAGE_ROOT%\com_port.txt" set /p "COM_PORT="<"%STAGE_ROOT%\com_port.txt"
)

set "TRANSPORT="
if /I "%MODE%"=="recovery" (
    if "%PREFER_SERIAL%"=="1" if defined COM_PORT (
        call :collect_acm_serial
        if errorlevel 1 (
            set "EXIT_CODE=1"
            goto :cleanup_and_finish
        )
        set "TRANSPORT=acm_serial:%COM_PORT%"
        goto :do_sanitize
    )
    if defined TARGET if defined HDC_EXE (
        call :collect_hdc_recovery
        if errorlevel 1 (
            set "EXIT_CODE=1"
            goto :cleanup_and_finish
        )
        set "TRANSPORT=hdc:%TARGET%"
        goto :do_sanitize
    )
    if defined COM_PORT (
        call :collect_acm_serial
        if errorlevel 1 (
            set "EXIT_CODE=1"
            goto :cleanup_and_finish
        )
        set "TRANSPORT=acm_serial:%COM_PORT%"
        goto :do_sanitize
    )
    echo [ERROR] No online HDC device or 12D1:5000/5001 ACM COM port detected.
    echo Please enter PaeoniaOS Recovery and check USB connection.
    set "EXIT_CODE=1"
    goto :cleanup_and_finish
)

rem === System minimal / full mode ===
if defined TARGET if defined HDC_EXE (
    call :collect_hdc_system
    set "TRANSPORT=hdc:%TARGET%"
    goto :do_sanitize
)
if defined COM_PORT (
    echo [INFO] No HDC device found; switching to ACM Recovery serial port %COM_PORT% ...
    set "MODE=recovery"
    call :collect_acm_serial
    if errorlevel 1 (
        set "EXIT_CODE=1"
        goto :cleanup_and_finish
    )
    set "TRANSPORT=acm_serial:%COM_PORT%"
    goto :do_sanitize
)
echo [ERROR] No online HDC device or 12D1:5000 ACM COM port detected.
echo Enable USB debugging for normal boot, or enter PaeoniaOS Recovery for rescue export.
set "EXIT_CODE=1"
goto :cleanup_and_finish

:do_sanitize
echo [3/4] Running mandatory 22-category local sanitization and SUMMARY.txt generation...
%PY_CMD% -B "%SANITIZER_PY%" --input "%RAW_DIR%" --output "%SAN_DIR%" --summary "%SAN_DIR%\SANITIZE-SUMMARY.txt" --summary-overview "%SAN_DIR%\SUMMARY.txt" --mode-label "%MODE%" --transport-label "%TRANSPORT%"
if errorlevel 1 (
    echo [ERROR] Local sanitization failed; packaging aborted to protect privacy.
    set "EXIT_CODE=1"
    goto :cleanup_and_finish
)
if exist "%SAN_DIR%\from_recovery\SANITIZE-SUMMARY.txt" (
    %PY_CMD% -B "%SANITIZER_PY%" --helper merge-recovery-summary "%SAN_DIR%\SANITIZE-SUMMARY.txt" "%SAN_DIR%\from_recovery\SANITIZE-SUMMARY.txt"
)
if exist "%TEMPLATE_TXT%" (
    copy /Y "%TEMPLATE_TXT%" "%SAN_DIR%\FEEDBACK-TEMPLATE.txt" >nul
) else (
    %PY_CMD% -B "%SANITIZER_PY%" --helper write-template "%SAN_DIR%\FEEDBACK-TEMPLATE.txt"
)

set "ARCHIVE_NAME=dijun_logs_%MODE%_%TS%.%FORMAT%"
set "ARCHIVE_PATH=%OUT_DIR%\%ARCHIVE_NAME%"
echo [4/4] Packing sanitized diagnostic archive: "%ARCHIVE_PATH%" ...
%PY_CMD% -B "%SANITIZER_PY%" --helper pack-archive "%SAN_DIR%" "%ARCHIVE_PATH%" "%FORMAT%" "%MODE%" "%TRANSPORT%"
if errorlevel 1 (
    echo [ERROR] Failed to pack output archive.
    set "EXIT_CODE=1"
    goto :cleanup_and_finish
)
copy /Y "%SAN_DIR%\SUMMARY.txt" "%OUT_DIR%\SUMMARY.txt" >nul
copy /Y "%SAN_DIR%\SANITIZE-SUMMARY.txt" "%OUT_DIR%\SANITIZE-SUMMARY.txt" >nul
copy /Y "%SAN_DIR%\FEEDBACK-TEMPLATE.txt" "%OUT_DIR%\FEEDBACK-TEMPLATE.txt" >nul

echo.
echo ================ COLLECTION COMPLETE ================
echo Archive  : "%ARCHIVE_PATH%"
echo Summary  : "%OUT_DIR%\SUMMARY.txt"
echo Sanitize : "%OUT_DIR%\SANITIZE-SUMMARY.txt"
echo Template : "%OUT_DIR%\FEEDBACK-TEMPLATE.txt"
echo =====================================================
goto :cleanup_and_finish

rem ==================== Subroutines ====================

:run_hdc_shell
set "RCMD=%~1"
set "OUTF=%~2"
set "TMPF=%STAGE_ROOT%\hdc_cmd.tmp"
"%HDC_EXE%" -t "%TARGET%" shell "( %RCMD% ); printf '\n__DIJUN_RC__=%%d__\n' $?" > "%TMPF%" 2>&1
%PY_CMD% -B "%SANITIZER_PY%" --helper parse-hdc-rc "%TMPF%" "%OUTF%"
exit /b %ERRORLEVEL%

:collect_hdc_file
set "RFILE=%~1"
set "LFILE=%~2"
set "TBYT=%~3"
for %%P in ("%LFILE%") do if not exist "%%~dpP" mkdir "%%~dpP" >nul 2>&1
call :run_hdc_shell "if [ -L '%RFILE%' ]; then exit 1; elif [ -f '%RFILE%' ]; then tail -c %TBYT% '%RFILE%'; else exit 1; fi" "%LFILE%"
if errorlevel 1 if exist "%LFILE%" del /Q "%LFILE%" >nul 2>&1
exit /b 0

:collect_hdc_dir
set "DLBL=%~1"
set "RDIR=%~2"
set "LSUB=%~3"
set "MCNT=%~4"
set "TBYT=%~5"
set "EMOD=%~6"
if not exist "%RAW_DIR%\%LSUB%" mkdir "%RAW_DIR%\%LSUB%"
set "LFILE=%STAGE_ROOT%\list_%DLBL%.txt"
set "SFILE=%STAGE_ROOT%\safe_%DLBL%.txt"
call :run_hdc_shell "[ -d '%RDIR%' ] && ls -1t '%RDIR%' 2>/dev/null | head -n %MCNT%" "%LFILE%"
if errorlevel 1 exit /b 0
%PY_CMD% -B "%SANITIZER_PY%" --helper filter-dir-list "%LFILE%" "%SFILE%" "%EMOD%"
if not exist "%SFILE%" exit /b 0
for /f "usebackq delims=" %%F in ("%SFILE%") do (
    set "FN=%%F"
    if not "!FN!"=="" (
        call :run_hdc_shell "if [ -L '%RDIR%/!FN!' ]; then exit 1; elif [ -f '%RDIR%/!FN!' ]; then tail -c %TBYT% '%RDIR%/!FN!'; else exit 1; fi" "%RAW_DIR%\%LSUB%\!FN!"
        if errorlevel 1 if exist "%RAW_DIR%\%LSUB%\!FN!" del /Q "%RAW_DIR%\%LSUB%\!FN!" >nul 2>&1
    )
)
exit /b 0

:collect_hdc_system
echo [1/4] Collecting Build ID, kernel logs and core runtime states via HDC (%TARGET%)...
mkdir "%RAW_DIR%\system" >nul 2>&1
mkdir "%RAW_DIR%\kernel" >nul 2>&1
mkdir "%RAW_DIR%\data\hilog" >nul 2>&1
call :run_hdc_shell "uname -a" "%RAW_DIR%\system\uname.txt"
call :run_hdc_shell "cat /proc/uptime 2>/dev/null" "%RAW_DIR%\system\uptime.txt"
call :run_hdc_shell "cat /proc/cmdline 2>/dev/null" "%RAW_DIR%\system\cmdline.txt"
call :run_hdc_shell "cat /sys/fs/selinux/enforce 2>/dev/null || getenforce 2>/dev/null" "%RAW_DIR%\system\selinux_enforce.txt"
call :run_hdc_shell "(printf 'const.dijun.build.version='; param get const.dijun.build.version 2>/dev/null; echo; cat /vendor/etc/param/dijun_core.para 2>/dev/null; printf 'const.product.software.version='; param get const.product.software.version 2>/dev/null; echo; printf 'const.ohos.fullname='; param get const.ohos.fullname 2>/dev/null; echo; getprop ro.build.display.id 2>/dev/null; true)" "%RAW_DIR%\system\version_info.txt"
call :run_hdc_shell "dmesg 2>/dev/null | tail -c 1048576" "%RAW_DIR%\kernel\dmesg.txt"
call :collect_hdc_dir "pstore" "/sys/fs/pstore" "pstore" 16 1048576 "all"
call :collect_hdc_file "/data/vendor/display/display_color_runtime.state" "%RAW_DIR%\data\vendor_display\display_color_runtime.state" 131072
call :collect_hdc_file "/data/vendor/display/ambient_cct.state" "%RAW_DIR%\data\vendor_display\ambient_cct.state" 65536
call :collect_hdc_file "/data/vendor/display/mi_disp_policy.conf" "%RAW_DIR%\data\vendor_display\mi_disp_policy.conf" 65536
call :collect_hdc_file "/data/vendor/audio_vdi_diag.log" "%RAW_DIR%\data\vendor_audio\audio_vdi_diag.log" 262144
call :collect_hdc_file "/data/vendor/dijun/audio_runtime.state" "%RAW_DIR%\data\vendor_dijun\audio_runtime.state" 65536
call :collect_hdc_file "/data/vendor/sensor_bridge_diag.log" "%RAW_DIR%\data\vendor_gnss\sensor_bridge_diag.log" 262144
call :collect_hdc_file "/data/dijun-sidecar/data_vendor/camera/offlinelog/MiCam_Debug_MiviErrorInfoDump.txt" "%RAW_DIR%\data\sidecar_camera\MiCam_Debug_MiviErrorInfoDump.txt" 524288
call :collect_hdc_file "/data/vendor/dijun/cam_aidl_backend_diag.txt" "%RAW_DIR%\data\vendor_dijun\cam_aidl_backend_diag.txt" 262144
call :collect_hdc_file "/data/dijun-sidecar/data_vendor/xring_cam_host.log" "%RAW_DIR%\data\sidecar_vendor\xring_cam_host.log" 262144
if /I "%MODE%"=="minimal" (
    echo [2/4] Collecting recent fault logs and hilog tail (minimal mode)...
    call :collect_hdc_dir "faultlogger" "/data/log/faultlog/faultlogger" "data\faultlogger" 16 524288 "all"
    call :run_hdc_shell "hilog -x 2>/dev/null | tail -c 1048576" "%RAW_DIR%\data\hilog\hilog_snapshot.log"
    call :collect_hdc_dir "hilog" "/data/log/hilog" "data\hilog" 6 524288 "log_or_txt"
    call :collect_hdc_dir "vdijun" "/data/vendor/dijun" "data\vendor_dijun" 16 262144 "diag"
) else (
    echo [2/4] Collecting full diagnostic logs and subsystem states (full mode)...
    call :run_hdc_shell "ps -ef 2>/dev/null || ps 2>/dev/null" "%RAW_DIR%\system\ps.txt"
    call :run_hdc_shell "df -h 2>/dev/null || df 2>/dev/null" "%RAW_DIR%\system\df.txt"
    call :run_hdc_shell "cat /proc/mounts 2>/dev/null" "%RAW_DIR%\system\mounts.txt"
    call :run_hdc_shell "lsmod 2>/dev/null || cat /proc/modules 2>/dev/null" "%RAW_DIR%\system\modules.txt"
    call :collect_hdc_dir "faultlogger" "/data/log/faultlog/faultlogger" "data\faultlogger" 48 1048576 "all"
    call :run_hdc_shell "hilog -x 2>/dev/null | tail -c 2097152" "%RAW_DIR%\data\hilog\hilog_snapshot.log"
    call :collect_hdc_dir "hilog" "/data/log/hilog" "data\hilog" 24 1048576 "log_or_txt"
    call :collect_hdc_dir "selinux" "/data/log/selinux_audit" "data\selinux_audit" 24 1048576 "all"
    call :collect_hdc_dir "selinuxv" "/data/vendor/dijun/selinux_audit" "data\selinux_audit_vendor" 16 524288 "all"
    call :collect_hdc_dir "vdijun" "/data/vendor/dijun" "data\vendor_dijun" 40 524288 "diag"
    call :collect_hdc_dir "vdisp" "/data/vendor/display" "data\vendor_display" 16 262144 "diag"
    call :collect_hdc_dir "vgnss" "/data/vendor/gnss" "data\vendor_gnss" 16 262144 "diag"
    call :collect_hdc_dir "scvend" "/data/dijun-sidecar/data_vendor" "data\sidecar_vendor" 24 524288 "diag"
)
exit /b 0

:collect_hdc_recovery
echo [1/4] Triggering PaeoniaOS Recovery sanitized export via HDC (%TARGET%)...
set "EXP_OUT=%STAGE_ROOT%\rec_export.txt"
call :run_hdc_shell "if [ -x /bin/export-fault-bundle ]; then /bin/export-fault-bundle --try-mount-data-ro --no-mirror; elif [ -x /sbin/dijun-recovery ]; then /sbin/dijun-recovery --export-fault-bundle --try-mount-data-ro --no-mirror; else exit 127; fi" "%EXP_OUT%"
if not errorlevel 1 (
    set "RPATH="
    set "RSHA="
    for /f "usebackq tokens=1,* delims==" %%K in ("%EXP_OUT%") do (
        if "%%K"=="DIJUN_FAULT_EXPORT_PATH" set "RPATH=%%L"
        if "%%K"=="DIJUN_FAULT_EXPORT_SHA256" set "RSHA=%%L"
    )
    findstr /C:"DIJUN_FAULT_EXPORT_DONE rc=0" "%EXP_OUT%" >nul 2>&1
    if not errorlevel 1 if defined RPATH (
        echo [2/4] Pulling device recovery bundle: !RPATH! ...
        "%HDC_EXE%" -t "%TARGET%" file recv "!RPATH!" "%STAGE_ROOT%\recovery_bundle.tar.gz" >nul 2>&1
        if exist "%STAGE_ROOT%\recovery_bundle.tar.gz" (
            %PY_CMD% -B "%SANITIZER_PY%" --helper extract-tgz "%STAGE_ROOT%\recovery_bundle.tar.gz" "%RAW_DIR%\from_recovery" "!RSHA!"
            if errorlevel 2 (
                echo [ERROR] Recovery bundle SHA-256 verification failed; aborted.
                exit /b 1
            )
            if not errorlevel 1 exit /b 0
        )
    )
)
echo [2/4] Falling back to individual Recovery log collection...
mkdir "%RAW_DIR%\kernel" >nul 2>&1
call :run_hdc_shell "dmesg 2>/dev/null | tail -c 1048576" "%RAW_DIR%\kernel\dmesg.txt"
call :collect_hdc_dir "pstore" "/sys/fs/pstore" "pstore" 32 1048576 "all"
call :collect_hdc_dir "tmplogs" "/tmp" "recovery" 16 1048576 "log_or_txt"
call :collect_hdc_dir "faultlogger" "/data/log/faultlog/faultlogger" "data\faultlogger" 32 524288 "all"
call :collect_hdc_dir "hilog" "/data/log/hilog" "data\hilog" 16 524288 "log_or_txt"
exit /b 0

:collect_acm_serial
echo [1/4] Connecting to 12D1:5000 ACM rescue serial (%COM_PORT%)...
set "ACM_OUT=%STAGE_ROOT%\acm_resp.txt"
%PY_CMD% -B "%SANITIZER_PY%" --helper win-acm-serial "%COM_PORT%" "%ACM_OUT%"
set "ACM_RC=%ERRORLEVEL%"
if "%ACM_RC%"=="3" (
    echo [ERROR] Recovery PIN lock is active. Unlock on phone screen first and retry.
    exit /b 1
)
if "%ACM_RC%"=="10" (
    echo [INFO] Stage-1 DIJUNSERIAL detected. Enter PaeoniaOS Recovery or wait for normal boot.
    exit /b 1
)
if not "%ACM_RC%"=="0" (
    echo [ERROR] ACM serial export failed (rc=%ACM_RC%). Ensure device is in unlocked Recovery.
    exit /b 1
)
echo [2/4] Verifying ACM serial archive payload...
%PY_CMD% -B "%SANITIZER_PY%" --helper parse-acm-b64 "%ACM_OUT%" "%STAGE_ROOT%\acm_bundle.tar.gz" "%RAW_DIR%\from_recovery"
exit /b %ERRORLEVEL%

:cleanup_and_finish
if defined STAGE_ROOT if exist "%STAGE_ROOT%" (
    if defined PY_CMD (
        %PY_CMD% -B "%SANITIZER_PY%" --helper rmtree "%STAGE_ROOT%" >nul 2>&1
    ) else (
        rmdir /S /Q "%STAGE_ROOT%" >nul 2>&1
    )
)
:finish
if "%NO_PAUSE%"=="0" pause
endlocal & exit /b %EXIT_CODE%
