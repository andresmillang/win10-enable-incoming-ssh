#Requires -Version 5.1
<#
.SYNOPSIS
    Enables INCOMING SSH on Windows 10/11 by installing and configuring the
    OpenSSH Server, then works around the common host-key permission bug that
    silently prevents the sshd service from starting.

.DESCRIPTION
    Windows ships an SSH *client* by default, so outgoing `ssh` works out of the
    box, but you cannot SSH *into* the machine until the OpenSSH *Server* feature
    is installed and the `sshd` service is running and listening on port 22.

    A frequent gotcha: after installing the server, `sshd` fails to start with
    "The OpenSSH SSH Server service terminated unexpectedly" and an empty log.
    The real cause is that the auto-generated private host keys in
    C:\ProgramData\ssh have an access-control entry for your user account, which
    trips sshd's strict-permission check ("no hostkeys available -- exiting").

    This script:
      1. Verifies it is running elevated (Administrator).
      2. Installs the OpenSSH.Server Windows capability (if missing).
      3. Repairs the ACLs on the private host keys (SYSTEM + Administrators only).
      4. Sets the sshd service to Automatic and starts it.
      5. Ensures an inbound firewall rule for the SSH port exists.
      6. Optionally sets the default shell for incoming sessions to PowerShell.
      7. Verifies the server is listening and prints how to connect.

    The script is idempotent: it is safe to re-run.

.PARAMETER Port
    TCP port for sshd to listen on. Default: 22. Changing this updates
    sshd_config and the firewall rule.

.PARAMETER DefaultShell
    Shell that incoming SSH sessions land in. One of: Default (leave the
    OpenSSH default, cmd.exe), PowerShell, or Pwsh (PowerShell 7+, if installed).
    Default: Default.

.PARAMETER SkipFirewall
    Do not create/modify the inbound firewall rule.

.EXAMPLE
    .\Enable-IncomingSSH.ps1
    Installs and starts the server with default settings.

.EXAMPLE
    .\Enable-IncomingSSH.ps1 -DefaultShell PowerShell
    Same, but incoming sessions open a PowerShell prompt.

.NOTES
    Run from an elevated PowerShell prompt. MIT licensed. No warranty.
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 65535)]
    [int]$Port = 22,

    [ValidateSet('Default', 'PowerShell', 'Pwsh')]
    [string]$DefaultShell = 'Default',

    [switch]$SkipFirewall
)

$ErrorActionPreference = 'Stop'

function Write-Step { param([string]$Message) Write-Host "==> $Message" -ForegroundColor Cyan }
function Write-Ok   { param([string]$Message) Write-Host "    [ok] $Message" -ForegroundColor Green }
function Write-Warn { param([string]$Message) Write-Host "    [!] $Message" -ForegroundColor Yellow }

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($id)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not (Test-Admin)) {
    throw "This script must be run from an ELEVATED PowerShell prompt (Run as administrator)."
}

# ---------------------------------------------------------------------------
Write-Step "Checking OpenSSH Server capability"
$serverCap = Get-WindowsCapability -Online | Where-Object Name -like 'OpenSSH.Server*'
if ($serverCap.State -ne 'Installed') {
    Write-Warn "OpenSSH Server not installed - installing now (this can take a minute)..."
    Add-WindowsCapability -Online -Name 'OpenSSH.Server~~~~0.0.1.0' | Out-Null
    Write-Ok "OpenSSH Server installed."
} else {
    Write-Ok "OpenSSH Server already installed."
}

# Starting the service the first time generates the host keys and sshd_config.
$sshDir = Join-Path $env:ProgramData 'ssh'
if (-not (Test-Path (Join-Path $sshDir 'ssh_host_ed25519_key'))) {
    Write-Step "Generating host keys (first-run initialization)"
    # A brief start attempt (or ssh-keygen -A) creates the keys and config.
    & "$env:WINDIR\System32\OpenSSH\ssh-keygen.exe" -A | Out-Null
    Write-Ok "Host keys generated in $sshDir."
}

# ---------------------------------------------------------------------------
Write-Step "Repairing private host-key permissions (SYSTEM + Administrators only)"
$fixedAny = $false
Get-ChildItem (Join-Path $sshDir 'ssh_host_*_key') -ErrorAction SilentlyContinue | ForEach-Object {
    $file = $_.FullName
    & icacls $file /setowner "BUILTIN\Administrators" | Out-Null
    & icacls $file /inheritance:r | Out-Null
    & icacls $file /grant:r "SYSTEM:(F)" "BUILTIN\Administrators:(F)" | Out-Null
    # Remove any lingering per-user / broad ACEs that break strict mode.
    foreach ($principal in @("$env:USERDOMAIN\$env:USERNAME", 'BUILTIN\Users', 'NT AUTHORITY\Authenticated Users')) {
        & icacls $file /remove:g "$principal" | Out-Null
    }
    $fixedAny = $true
}
if ($fixedAny) { Write-Ok "Host-key ACLs locked down." } else { Write-Warn "No host keys found to repair." }

# ---------------------------------------------------------------------------
if ($Port -ne 22) {
    Write-Step "Setting sshd to listen on port $Port"
    $cfgPath = Join-Path $sshDir 'sshd_config'
    $cfg = Get-Content $cfgPath -Raw
    $cfg = $cfg -replace '(?m)^\s*#?\s*Port\s+\d+\s*$', ''
    $cfg = "Port $Port`r`n" + $cfg.TrimStart()
    Set-Content -Path $cfgPath -Value $cfg -Encoding ascii
    Write-Ok "sshd_config Port set to $Port."
}

# ---------------------------------------------------------------------------
Write-Step "Configuring and starting the sshd service"
Set-Service -Name sshd -StartupType Automatic
try {
    Restart-Service sshd -ErrorAction Stop
} catch {
    Start-Service sshd
}
Start-Sleep -Seconds 2
$svc = Get-Service sshd
if ($svc.Status -ne 'Running') {
    throw "sshd did not start. Run scripts\Test-IncomingSSH.ps1 and check the troubleshooting section in README.md."
}
Write-Ok "sshd is running (StartType: $((Get-Service sshd).StartType))."

# ---------------------------------------------------------------------------
if ($DefaultShell -ne 'Default') {
    Write-Step "Setting default shell for incoming sessions to $DefaultShell"
    $shellPath = switch ($DefaultShell) {
        'PowerShell' { "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe" }
        'Pwsh'       { (Get-Command pwsh.exe -ErrorAction SilentlyContinue).Source }
    }
    if (-not $shellPath -or -not (Test-Path $shellPath)) {
        Write-Warn "Requested shell not found; leaving OpenSSH default (cmd.exe)."
    } else {
        New-Item -Path 'HKLM:\SOFTWARE\OpenSSH' -Force | Out-Null
        New-ItemProperty -Path 'HKLM:\SOFTWARE\OpenSSH' -Name DefaultShell -Value $shellPath -PropertyType String -Force | Out-Null
        Write-Ok "DefaultShell set to $shellPath."
    }
}

# ---------------------------------------------------------------------------
if (-not $SkipFirewall) {
    Write-Step "Ensuring inbound firewall rule for port $Port"
    $ruleName = "OpenSSH-Server-In-TCP-$Port"
    $existing = Get-NetFirewallRule -Name $ruleName -ErrorAction SilentlyContinue
    if (-not $existing) {
        New-NetFirewallRule -Name $ruleName -DisplayName "OpenSSH Server (sshd) inbound $Port" `
            -Enabled True -Direction Inbound -Protocol TCP -Action Allow -LocalPort $Port | Out-Null
        Write-Ok "Firewall rule '$ruleName' created."
    } else {
        Write-Ok "Firewall rule '$ruleName' already present."
    }
}

# ---------------------------------------------------------------------------
Write-Step "Verifying listener"
$listening = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue
if ($listening) {
    Write-Ok "sshd is listening on port $Port."
} else {
    Write-Warn "Could not confirm a listener on port $Port. Check 'Get-Service sshd' and the log at $sshDir\logs\sshd.log."
}

Write-Host ""
Write-Host "Incoming SSH is enabled." -ForegroundColor Green
$user = "$env:USERNAME"
Write-Host "Connect from another machine with:" -ForegroundColor White
$ips = Get-NetIPAddress -AddressFamily IPv4 |
    Where-Object { $_.IPAddress -notlike '169.254.*' -and $_.IPAddress -ne '127.0.0.1' } |
    Select-Object -ExpandProperty IPAddress
foreach ($ip in $ips) {
    if ($Port -eq 22) { Write-Host "    ssh $user@$ip" }
    else              { Write-Host "    ssh -p $Port $user@$ip" }
}
Write-Host ""
Write-Host "Log in with this account's Windows password, or add a public key to" -ForegroundColor Gray
Write-Host "  $env:USERPROFILE\.ssh\authorized_keys" -ForegroundColor Gray
Write-Host "(For an Administrator account, keys go in $sshDir\administrators_authorized_keys instead.)" -ForegroundColor Gray
