# Pornește serverul PortScope cu drepturi de Administrator, necesare pentru
# motoarele nmap (half-open SYN, Xmas, UDP). Cere confirmare UAC dacă nu e deja elevat.
# Utilizare: click dreapta > Run with PowerShell, sau: powershell -ExecutionPolicy Bypass -File start-admin.ps1
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) {
  Start-Process powershell -Verb RunAs -ArgumentList "-NoExit -ExecutionPolicy Bypass -File `"$PSCommandPath`""
  exit
}
Set-Location $PSScriptRoot
$busy = Get-NetTCPConnection -LocalPort 8787 -State Listen -ErrorAction SilentlyContinue
if ($busy) { Write-Warning "Portul 8787 este deja ocupat (PID $($busy.OwningProcess)). Oprește serverul vechi înainte."; return }
Write-Host 'PortScope pornește ca Administrator: motoarele SYN / Xmas / UDP sunt disponibile.' -ForegroundColor Green
node server.mjs
