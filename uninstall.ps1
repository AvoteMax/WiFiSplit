# WiFiSplit uninstaller. Run elevated.
$ErrorActionPreference = "Continue"
Start-Transcript -Path "C:\ProgramData\WiFiSplit-uninstall-log.txt" -Force

Write-Output "=== 1. Stop WiFiSplit ==="
Get-Process -Name "WiFiSplit" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue

Write-Output "=== 2. Remove the scheduled task ==="
Unregister-ScheduledTask -TaskName "WiFiSplit" -Confirm:$false -ErrorAction SilentlyContinue

Write-Output "=== 3. Remove any leftover split routes ==="
$wifiAd = Get-NetAdapter | Where-Object { $_.PhysicalMediaType -match "80211" -and $_.Name -notlike "Local Area Connection*" } | Select-Object -First 1
$wifiIdx = if ($wifiAd) { $wifiAd.ifIndex } else { -1 }
Get-NetRoute -AddressFamily IPv4,IPv6 -ErrorAction SilentlyContinue |
    Where-Object { $_.RouteMetric -eq 7 -and ($_.DestinationPrefix.ToString().EndsWith("/32") -or $_.DestinationPrefix.ToString().EndsWith("/128")) -and ($_.InterfaceIndex -eq 1 -or $_.InterfaceIndex -eq $wifiIdx) } |
    Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue

Write-Output "=== 4. Restore WiFi metric to automatic ==="
if ($wifiAd) {
    Set-NetIPInterface -InterfaceAlias $wifiAd.Name -AddressFamily IPv4 -AutomaticMetric Enabled -ErrorAction SilentlyContinue
    Set-NetIPInterface -InterfaceAlias $wifiAd.Name -AddressFamily IPv6 -AutomaticMetric Enabled -ErrorAction SilentlyContinue
}

Write-Output "=== 5. Delete program files and settings ==="
Remove-Item "C:\ProgramData\WiFiSplit" -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item "$env:LOCALAPPDATA\WiFiSplit" -Recurse -Force -ErrorAction SilentlyContinue

Write-Output "=== DONE - WiFiSplit removed, network back to defaults ==="
Stop-Transcript
