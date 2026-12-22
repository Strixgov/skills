@echo off
setlocal
rem strix-verify — Windows entry point for the bundled @strixgov/verifier.
rem Mirrors bin/strix-verify (the POSIX entry point) exactly: same resolution
rem order, same exit-code passthrough. Windows cannot execute a
rem shebang'd sh script directly, so this .cmd is the real launcher on this
rem platform; keep the two in sync if the resolution logic ever changes.
set "PLUGIN_ROOT=%~dp0.."
set "VENDORED=%PLUGIN_ROOT%\vendor\strixgov-verifier\bin\verify.mjs"

if exist "%VENDORED%" (
  node "%VENDORED%" %*
  exit /b %ERRORLEVEL%
)

echo strix-verify: the bundled verifier is missing. Reinstall the strix-verifier plugin. 1>&2
exit /b 2
