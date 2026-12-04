# WiFiSplit installer. Run elevated (one UAC prompt).
$ErrorActionPreference = "Stop"
Start-Transcript -Path "C:\ProgramData\WiFiSplit-install-log.txt" -Force

try {
    $src = Split-Path -Parent $MyInvocation.MyCommand.Path
    $dst = "C:\ProgramData\WiFiSplit"

    Write-Output "=== 1. Stop any running instance ==="
    Get-Process -Name WiFiSplit -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    for ($i = 0; $i -lt 6 -and (Get-Process -Name WiFiSplit -ErrorAction SilentlyContinue); $i++) { Start-Sleep -Milliseconds 500 }
    Start-Sleep -Milliseconds 500   # let the exe image lock release
    if (Get-Process -Name WiFiSplit -ErrorAction SilentlyContinue) { throw "WiFiSplit is still running and cannot be stopped - close it from its tray menu and re-run the installer." }

    Write-Output "=== 2. Copy files to $dst ==="
    New-Item -ItemType Directory -Force -Path $dst | Out-Null
    foreach ($f in @("WiFiSplit.exe", "WiFiSplitTest.exe", "register-task.ps1")) {
        for ($try = 1; ; $try++) {
            try { Copy-Item "$src\$f" $dst -Force; break }
            catch {
                if ($try -ge 4) { throw }
                Write-Output "  $f locked, retrying ($try/3)..."
                Start-Sleep -Seconds 1
            }
        }
    }
    Get-ChildItem $dst | Format-Table -AutoSize Name,Length

    Write-Output "=== 3. Make sure WiFi is not the preferred connection ==="
    $wifiAd = Get-NetAdapter | Where-Object { $_.PhysicalMediaType -match "80211" -and $_.Name -notlike "Local Area Connection*" } | Select-Object -First 1
    if ($wifiAd) {
        $wifiMetric = (Get-NetIPInterface -InterfaceAlias $wifiAd.Name -AddressFamily IPv4 -ErrorAction SilentlyContinue).InterfaceMetric
        $other = Get-NetIPInterface -AddressFamily IPv4 | Where-Object { $_.InterfaceAlias -ne $wifiAd.Name -and $_.ConnectionState -eq "Connected" } | Sort-Object InterfaceMetric | Select-Object -First 1
        if ($other -and $wifiMetric -le $other.InterfaceMetric) {
            Write-Output "WiFi metric $wifiMetric is not worse than the other connection's $($other.InterfaceMetric) - lowering WiFi priority"
            & netsh.exe interface ipv4 set interface name="$($wifiAd.Name)" metric=100
            & netsh.exe interface ipv6 set interface name="$($wifiAd.Name)" metric=100
        } else {
            Write-Output "OK: another connection is preferred (WiFi metric $wifiMetric, other connection's metric $(if ($other) { $other.InterfaceMetric } else { 'n/a' }))"
        }
    } else {
        Write-Output "No wireless adapter found yet - WiFiSplit will use one automatically once WiFi connects."
    }

    Write-Output "=== 4. Route engine test with admin rights (adds and removes one test route + IPv6 black-hole test) ==="
    & "$dst\WiFiSplitTest.exe" --routetest --blackholetest

    Write-Output "=== 5. Register silent start-at-logon task ==="
    & "$dst\register-task.ps1"

    Write-Output "=== 6. Start WiFiSplit now ==="
    Start-Process "$dst\WiFiSplit.exe"
    Start-Sleep -Seconds 3
    $p = Get-Process -Name "WiFiSplit" -ErrorAction SilentlyContinue
    if ($p) { Write-Output ("WiFiSplit running, PID " + $p.Id + ", memory " + [int]($p.PrivateMemorySize64 / 1KB) + " KB") }
    else    { Write-Output "WARNING: WiFiSplit did not start - check C:\ProgramData\WiFiSplit\log.txt" }

    Write-Output "=== DONE ==="
}
catch {
    Write-Output "INSTALL ERROR: $($_.Exception.Message)"
}
finally {
    Stop-Transcript
}
