@echo off
REM ===========================================================================
REM CVE-2013-3900 Mitigation (WinVerifyTrust / Nessus Plugin 166555)
REM Run from an elevated (Administrator) Command Prompt.
REM Sets REG_DWORD EnableCertPaddingCheck=1 on BOTH 64-bit and Wow6432Node
REM Wintrust\Config registry paths, then verifies both values via reg query.
REM Reboot the host after running before triggering the Nessus rescan.
REM
REM Rollback (run elevated, then reboot):
REM   reg delete "HKLM\Software\Microsoft\Cryptography\Wintrust\Config" /v EnableCertPaddingCheck /f
REM   reg delete "HKLM\Software\Wow6432Node\Microsoft\Cryptography\Wintrust\Config" /v EnableCertPaddingCheck /f
REM ===========================================================================

echo Applying EnableCertPaddingCheck=1 (64-bit)...
reg add "HKLM\Software\Microsoft\Cryptography\Wintrust\Config" /v EnableCertPaddingCheck /t REG_DWORD /d 1 /f

echo Applying EnableCertPaddingCheck=1 (Wow6432Node)...
reg add "HKLM\Software\Wow6432Node\Microsoft\Cryptography\Wintrust\Config" /v EnableCertPaddingCheck /t REG_DWORD /d 1 /f

echo.
echo Verifying 64-bit path (expect 0x1)...
reg query "HKLM\Software\Microsoft\Cryptography\Wintrust\Config" /v EnableCertPaddingCheck

echo Verifying Wow6432Node path (expect 0x1)...
reg query "HKLM\Software\Wow6432Node\Microsoft\Cryptography\Wintrust\Config" /v EnableCertPaddingCheck

echo.
echo Done. Reboot the host to complete remediation.
