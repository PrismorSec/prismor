@echo off
rem Windows twin of the sh guard in the committed dogfood hook configs (#495).
rem Runs under cmd.exe and PowerShell alike. Picks the first python that can
rem import yaml, so a Microsoft Store "python" stub or a bare interpreter is skipped.
rem Opt-in (#1188): does nothing unless PRISMOR_DOGFOOD=1.
if not "%PRISMOR_DOGFOOD%"=="1" exit /b 0
set "PY=%PRISMOR_DEV_PYTHON%"
if not defined PY for %%c in (python py python3) do if not defined PY %%c -c "import yaml" <nul >nul 2>&1 && set "PY=%%c"
if not defined PY (
  echo prismor dogfood: no python with pyyaml found ^(pip install pyyaml, or set PRISMOR_DEV_PYTHON^) 1>&2
  rem The hook config sets this to 0 on prompt/session events and 1 on stop events.
  if defined PRISMOR_DOGFOOD_NOPY_EXIT exit /b %PRISMOR_DOGFOOD_NOPY_EXIT%
  exit /b 2
)
"%PY%" "%~dp0dev-hook.py" %*
exit /b %ERRORLEVEL%
