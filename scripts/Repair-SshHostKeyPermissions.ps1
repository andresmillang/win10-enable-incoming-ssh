#Requires -Version 5.1
<#
.SYNOPSIS
    Fixes the OpenSSH Server host-key permissions that cause sshd to fail with
    "no hostkeys available -- exiting".

.DESCRIPTION
    Windows OpenSSH runs a strict-permission check on the private host keys in
    C:\ProgramData\ssh. If any key grants access to a normal user account (or to
    BUILTIN\Users), sshd refuses to load it. When none of the keys load, the
    service starts and immediately dies -- often with an empty log, which makes
    this hard to diagnose.

    This script resets each private host key so that only NT AUTHORITY\SYSTEM and
    the BUILTIN\Administrators group have access, which is what sshd requires.

    Run this if you see any of:
      * "The OpenSSH SSH Server service terminated unexpectedly"
      * sshd starts then stops immediately
      * sshd.log / debug output shows "Bad owner" or "UNPROTECTED PRIVATE KEY FILE"
      * "sshd: no hostkeys available -- exiting"

.EXAMPLE
    .\Repair-SshHostKeyPermissions.ps1
    Repairs permissions, then restarts sshd.

.NOTES
    Run elevated (Administrator). MIT licensed. No warranty.
#>
[CmdletBinding()]
param(
    [switch]$NoRestart
)

$ErrorActionPreference = 'Stop'

$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run this from an ELEVATED PowerShell prompt (Run as administrator)."
}

$sshDir = Join-Path $env:ProgramData 'ssh'
$keys = Get-ChildItem (Join-Path $sshDir 'ssh_host_*_key') -ErrorAction SilentlyContinue
if (-not $keys) {
    throw "No host keys found in $sshDir. Is OpenSSH Server installed? (Generate keys with: ssh-keygen -A)"
}

foreach ($k in $keys) {
    $file = $k.FullName
    Write-Host "Repairing $($k.Name) ..." -ForegroundColor Cyan
    & icacls $file /setowner "BUILTIN\Administrators" | Out-Null
    & icacls $file /inheritance:r | Out-Null
    & icacls $file /grant:r "SYSTEM:(F)" "BUILTIN\Administrators:(F)" | Out-Null
    foreach ($principal in @("$env:USERDOMAIN\$env:USERNAME", 'BUILTIN\Users', 'NT AUTHORITY\Authenticated Users')) {
        & icacls $file /remove:g "$principal" | Out-Null
    }
}

Write-Host "Host-key permissions repaired. Current ACL on the ed25519 key:" -ForegroundColor Green
& icacls (Join-Path $sshDir 'ssh_host_ed25519_key')

if (-not $NoRestart) {
    Write-Host "Restarting sshd ..." -ForegroundColor Cyan
    Restart-Service sshd
    Start-Sleep -Seconds 2
    $status = (Get-Service sshd).Status
    if ($status -eq 'Running') { Write-Host "sshd is now Running." -ForegroundColor Green }
    else { Write-Warning "sshd status is '$status'. Check $sshDir\logs\sshd.log." }
}
