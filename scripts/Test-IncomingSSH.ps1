#Requires -Version 5.1
<#
.SYNOPSIS
    Diagnoses incoming SSH on this Windows machine and prints a health report.

.DESCRIPTION
    Read-only checks (makes no changes):
      * OpenSSH Server capability installed?
      * sshd service present, running, and set to Automatic?
      * Is something listening on the SSH port?
      * Do the private host keys have safe permissions?
      * Is there an inbound firewall rule for the port?
      * Grabs the local SSH banner to confirm sshd actually answers.

.PARAMETER Port
    SSH port to check. Default: 22.

.NOTES
    MIT licensed. No warranty.
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 65535)]
    [int]$Port = 22
)

function Result { param([string]$Name, [bool]$Pass, [string]$Detail)
    $mark = if ($Pass) { '[PASS]' } else { '[FAIL]' }
    $color = if ($Pass) { 'Green' } else { 'Red' }
    Write-Host ("{0,-6} {1,-32} {2}" -f $mark, $Name, $Detail) -ForegroundColor $color
}

Write-Host "Incoming-SSH health check (port $Port)" -ForegroundColor Cyan
Write-Host ("-" * 60)

# 1. Server capability
$cap = Get-WindowsCapability -Online | Where-Object Name -like 'OpenSSH.Server*'
Result 'OpenSSH Server installed' ($cap.State -eq 'Installed') $cap.State

# 2. Service
$svc = Get-Service sshd -ErrorAction SilentlyContinue
Result 'sshd service present' ($null -ne $svc) $(if ($svc) { '' } else { 'service not found' })
if ($svc) {
    Result 'sshd running' ($svc.Status -eq 'Running') "$($svc.Status)"
    Result 'sshd start type Automatic' ($svc.StartType -eq 'Automatic') "$($svc.StartType)"
}

# 3. Listener
$listen = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue
Result "listening on $Port" ($null -ne $listen) $(($listen.LocalAddress | Select-Object -Unique) -join ', ')

# 4. Host-key permissions
$sshDir = Join-Path $env:ProgramData 'ssh'
$badKeys = @()
Get-ChildItem (Join-Path $sshDir 'ssh_host_*_key') -ErrorAction SilentlyContinue | ForEach-Object {
    $acl = (& icacls $_.FullName) -join "`n"
    # Anything other than Administrators / SYSTEM having access is a problem.
    if ($acl -match 'BUILTIN\\Users|Authenticated Users' -or
        $acl -match [Regex]::Escape("$env:USERDOMAIN\$env:USERNAME")) {
        $badKeys += $_.Name
    }
}
Result 'host-key permissions safe' ($badKeys.Count -eq 0) $(if ($badKeys) { "loose: $($badKeys -join ', ')" } else { 'SYSTEM + Administrators only' })

# 5. Firewall
$fw = Get-NetFirewallRule -ErrorAction SilentlyContinue |
    Where-Object { $_.Enabled -eq 'True' -and $_.Direction -eq 'Inbound' -and $_.Action -eq 'Allow' } |
    Where-Object { ($_ | Get-NetFirewallPortFilter -ErrorAction SilentlyContinue).LocalPort -contains "$Port" }
Result "inbound firewall allow :$Port" ($null -ne $fw) $(if ($fw) { ($fw.DisplayName | Select-Object -First 1) } else { 'no matching enabled rule' })

# 6. Banner
$banner = $null
try {
    $c = New-Object Net.Sockets.TcpClient('127.0.0.1', $Port)
    $r = New-Object IO.StreamReader($c.GetStream())
    $banner = $r.ReadLine()
    $c.Close()
} catch { }
Result 'sshd answers (banner)' ([bool]$banner) $banner

Write-Host ("-" * 60)
if ($badKeys.Count -gt 0) {
    Write-Host "Fix loose host-key permissions with: .\Repair-SshHostKeyPermissions.ps1" -ForegroundColor Yellow
}
