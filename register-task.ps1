# Registers the silent "start at logon" scheduled task for WiFiSplit.
# Run elevated. The task starts WiFiSplit.exe with admin rights, silently, every logon.
param([string]$ExePath = "C:\ProgramData\WiFiSplit\WiFiSplit.exe")

$ErrorActionPreference = "Stop"

$action    = New-ScheduledTaskAction -Execute $ExePath
$trigger   = New-ScheduledTaskTrigger -AtLogOn -User "$env:USERDOMAIN\$env:USERNAME"
$principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Highest
$settings  = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -StartWhenAvailable

Register-ScheduledTask -TaskName "WiFiSplit" -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null

Write-Output "Scheduled task 'WiFiSplit' registered: silent start at logon, admin rights, no time limit."
