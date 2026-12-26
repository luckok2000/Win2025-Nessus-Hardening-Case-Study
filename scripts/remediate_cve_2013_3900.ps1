#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Applies Microsoft's opt-in mitigation for CVE-2013-3900 (WinVerifyTrust
    Signature Validation / Nessus Plugin 166555).

.DESCRIPTION
    Creates (if missing) and sets REG_DWORD EnableCertPaddingCheck = 1 on BOTH:
      - HKLM:\Software\Microsoft\Cryptography\Wintrust\Config
      - HKLM:\Software\Wow6432Node\Microsoft\Cryptography\Wintrust\Config

    Verifies both registry values after writing. A system reboot is required
    for the change to take full effect and clear Plugin 166555 on rescan.

.NOTES
    Rollback:
      To revert if a legacy signed installer or app breaks strict padding checks:
        Remove-ItemProperty -Path "HKLM:\Software\Microsoft\Cryptography\Wintrust\Config" -Name "EnableCertPaddingCheck"
        Remove-ItemProperty -Path "HKLM:\Software\Wow6432Node\Microsoft\Cryptography\Wintrust\Config" -Name "EnableCertPaddingCheck"
      (Or set each DWORD value to 0, then reboot.)
#>

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$RegistryPaths = @(
    'HKLM:\Software\Microsoft\Cryptography\Wintrust\Config',
    'HKLM:\Software\Wow6432Node\Microsoft\Cryptography\Wintrust\Config'
)
$ValueName = 'EnableCertPaddingCheck'
$ValueData = 1

foreach ($Path in $RegistryPaths) {
    if (-not (Test-Path -Path $Path)) {
        New-Item -Path $Path -Force | Out-Null
        Write-Host "Created missing key: $Path"
    }

    New-ItemProperty -Path $Path -Name $ValueName -Value $ValueData -PropertyType DWord -Force | Out-Null
    Write-Host "Set $ValueName=$ValueData (REG_DWORD) at $Path"
}

Write-Host "`nVerification:"
foreach ($Path in $RegistryPaths) {
    $Current = Get-ItemPropertyValue -Path $Path -Name $ValueName
    $HexValue = '0x{0:x}' -f $Current
    Write-Host "  $Path\$ValueName => $HexValue"
}

Write-Host "`nRemediation complete. Reboot the host before running the Nessus verification rescan."
