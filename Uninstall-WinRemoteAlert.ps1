[CmdletBinding()]
param(
    [string]$InstallDir = "C:\ProgramData\WinRemoteAlert"
)

$CurrentPrincipal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $CurrentPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error "Admin-Rechte erforderlich."
    exit 1
}

$TaskFolder = "\WinRemoteAlert\"
Get-ScheduledTask -TaskPath $TaskFolder -ErrorAction SilentlyContinue | Unregister-ScheduledTask -Confirm:$false

try {
    $Schedule = New-Object -ComObject "Schedule.Service"
    $Schedule.Connect()
    $Schedule.GetFolder("\").DeleteFolder("WinRemoteAlert", 0)
} catch {}

if (Test-Path $InstallDir) {
    Remove-Item -Path $InstallDir -Recurse -Force
}

Write-Host "WinRemoteAlert entfernt." -ForegroundColor Green