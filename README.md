# win10-enable-incoming-ssh

Turn on **incoming** SSH on Windows 10 / 11 in one command — and fix the host‑key
permission bug that makes `sshd` silently refuse to start.

Windows ships an SSH **client** by default, so *outgoing* `ssh` works out of the
box. But you cannot SSH **into** the machine until the OpenSSH **Server** feature
is installed and the `sshd` service is running and listening. This repo installs
and configures all of that, and — importantly — works around a common gotcha
that leaves people staring at a service that starts and instantly dies.

## TL;DR

Open **PowerShell as Administrator** and run:

```powershell
git clone https://github.com/<your-username>/win10-enable-incoming-ssh.git
cd win10-enable-incoming-ssh\scripts
Set-ExecutionPolicy -Scope Process Bypass -Force
.\Enable-IncomingSSH.ps1
```

Want incoming sessions to open in PowerShell instead of `cmd.exe`?

```powershell
.\Enable-IncomingSSH.ps1 -DefaultShell PowerShell
```

When it finishes it prints the exact `ssh user@ip` commands to connect from
another machine.

## What "incoming SSH doesn't work" looks like

| Symptom | What it means |
| --- | --- |
| `ssh` from this PC works, but nothing can `ssh` *into* it | OpenSSH **Server** isn't installed (only the client is). |
| `Get-WindowsCapability -Online` shows `OpenSSH.Server` = `NotPresent` | Server feature missing. |
| No process listening on port 22 | `sshd` service isn't installed or isn't running. |
| "The OpenSSH SSH Server service terminated unexpectedly" | Usually the **host‑key permission bug** below. |

## The host‑key permission bug (the part that wastes an afternoon)

After you install OpenSSH Server, the very first start generates private host
keys in `C:\ProgramData\ssh\`. On many systems those keys are created with an
access‑control entry for **your user account** (and sometimes `BUILTIN\Users`).

`sshd` runs a **strict permission check** on host keys: a private key must be
accessible only to `NT AUTHORITY\SYSTEM` and the `BUILTIN\Administrators` group.
If a key is "too open", sshd logs `Bad owner` / `UNPROTECTED PRIVATE KEY FILE`
and ignores it. When *every* key is rejected you get:

```
sshd: no hostkeys available -- exiting.
```

The service (running as `LocalSystem`) then dies immediately — and because it
dies so early, `C:\ProgramData\ssh\logs\sshd.log` is often **empty**, which is
why this is so confusing to diagnose.

### How to see the real error yourself

`sshd -t` (config test) passes and running `sshd -d` interactively as your admin
user often works — because *your* account can read the keys. The service fails
because it runs as **SYSTEM**. To reproduce the service's view, run sshd as
SYSTEM with debug output:

```powershell
# Runs sshd as SYSTEM on a throwaway port and captures the real error.
$bat = "$env:TEMP\sshd_dbg.cmd"
'"C:\Windows\System32\OpenSSH\sshd.exe" -ddd -p 2223 > "%TEMP%\sshd_dbg.out" 2>&1' |
    Set-Content $bat -Encoding ascii
schtasks /Create /TN sshd_dbg /TR "cmd /c $bat" /SC ONCE /ST 23:59 /RU SYSTEM /RL HIGHEST /F | Out-Null
schtasks /Run /TN sshd_dbg | Out-Null ; Start-Sleep 4
schtasks /End /TN sshd_dbg | Out-Null ; schtasks /Delete /TN sshd_dbg /F | Out-Null
Get-Content "$env:TEMP\sshd_dbg.out" -Tail 40
```

You'll see the `Bad owner` warnings and the `no hostkeys available` exit.

### The fix

`Enable-IncomingSSH.ps1` does this automatically, or run it standalone:

```powershell
.\Repair-SshHostKeyPermissions.ps1
```

It resets each `C:\ProgramData\ssh\ssh_host_*_key` so only SYSTEM and
Administrators have access:

```powershell
icacls <key> /setowner "BUILTIN\Administrators"
icacls <key> /inheritance:r
icacls <key> /grant:r "SYSTEM:(F)" "BUILTIN\Administrators:(F)"
icacls <key> /remove:g "<DOMAIN>\<you>" "BUILTIN\Users" "NT AUTHORITY\Authenticated Users"
```

Then `Restart-Service sshd`.

## Scripts

| Script | Purpose |
| --- | --- |
| [`scripts/Enable-IncomingSSH.ps1`](scripts/Enable-IncomingSSH.ps1) | One‑shot setup: install server, fix host‑key ACLs, start service, firewall rule, optional PowerShell default shell. Idempotent. |
| [`scripts/Repair-SshHostKeyPermissions.ps1`](scripts/Repair-SshHostKeyPermissions.ps1) | Just the host‑key permission fix, if the service won't start. |
| [`scripts/Test-IncomingSSH.ps1`](scripts/Test-IncomingSSH.ps1) | Read‑only health check: capability, service, listener, key permissions, firewall, and a live banner grab. |

## Manual steps (if you prefer not to run the script)

```powershell
# 1. Install the server (elevated).
Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0

# 2. Generate host keys and fix their permissions (see the bug section above).
& "$env:WINDIR\System32\OpenSSH\ssh-keygen.exe" -A
Get-ChildItem "$env:ProgramData\ssh\ssh_host_*_key" | ForEach-Object {
    icacls $_.FullName /setowner "BUILTIN\Administrators"
    icacls $_.FullName /inheritance:r
    icacls $_.FullName /grant:r "SYSTEM:(F)" "BUILTIN\Administrators:(F)"
}

# 3. Start the service and set it to auto-start.
Set-Service -Name sshd -StartupType Automatic
Start-Service sshd

# 4. Ensure the inbound firewall rule (the installer usually adds one named
#    "OpenSSH Server (sshd)"; create it if missing).
if (-not (Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -DisplayName 'OpenSSH Server (sshd)' `
        -Enabled True -Direction Inbound -Protocol TCP -Action Allow -LocalPort 22
}

# 5. (Optional) make incoming sessions open PowerShell instead of cmd.exe.
New-ItemProperty -Path "HKLM:\SOFTWARE\OpenSSH" -Name DefaultShell `
    -Value "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" `
    -PropertyType String -Force
```

## Connecting in

```powershell
ssh <windows-username>@<this-pc-ip>
```

Authenticate with the account's Windows password, or add your public key:

- **Standard user:** `C:\Users\<you>\.ssh\authorized_keys`
- **Administrator account:** `C:\ProgramData\ssh\administrators_authorized_keys`
  (Windows OpenSSH uses this single file for all admins by design.)

## Verifying

```powershell
.\Test-IncomingSSH.ps1
```

Expect `[PASS]` on: server installed, service running/Automatic, listening on
22, host‑key permissions safe, firewall rule present, and a banner like
`SSH-2.0-OpenSSH_for_Windows_9.5`.

## Security notes

- Enabling incoming SSH exposes a login service on your network. Only do this on
  machines and networks you trust, and prefer **key‑based** auth. To require
  keys, set `PasswordAuthentication no` in `C:\ProgramData\ssh\sshd_config` and
  restart sshd (add a key first so you don't lock yourself out).
- If you only need access over a private overlay network (e.g. a VPN or a mesh
  like Tailscale/ZeroTier), consider firewalling port 22 to that interface only.
- Keep the box patched — `sshd` is only as safe as the account passwords behind it.

## Uninstall / revert

```powershell
Stop-Service sshd
Set-Service sshd -StartupType Disabled
Remove-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0
# Optional cleanup:
Remove-ItemProperty -Path "HKLM:\SOFTWARE\OpenSSH" -Name DefaultShell -ErrorAction SilentlyContinue
Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP*' | Remove-NetFirewallRule
```

## License

[MIT](LICENSE). No warranty — review the scripts before running them elevated.
