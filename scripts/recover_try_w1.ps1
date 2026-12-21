# SPDX-License-Identifier: GPL-3.0-or-later
# PC convenience helper only. The actual recovery runs entirely on the phone
# once DWFrag is started (tap the app icon):
#   ExploitRunner -> DirtyFrag -> init-hook shellcode -> boot_w1.sh
#   -> libmkprofile.so + libghostlock.so W1 retry loop -> 45679 root shell + Permissive
# This script only triggers MainActivity and polls getenforce; it never runs
# libghostlock.so itself (to avoid conflicting with the on-device script).
param(
  [int]$DeviceWaitSec = 0,
  [int]$TimeoutSec = 180
)
$ErrorActionPreference = 'Continue'
$ADB = $env:ADB
if (-not $ADB) { $ADB = 'adb' }
$DEVICE_SERIAL = $env:ANDROID_SERIAL
$localConfig = Join-Path $PSScriptRoot 'local.ps1'
if (Test-Path -LiteralPath $localConfig) { . $localConfig }
if (-not (Get-Command $ADB -ErrorAction SilentlyContinue)) { Write-Output "adb not found: $ADB"; exit 2 }

function DeviceOnline() {
  $o = (& $ADB devices 2>&1 | Out-String)
  if ($DEVICE_SERIAL) {
    return ($o -match ("(?m)^" + [regex]::Escape($DEVICE_SERIAL) + "\s+device\b"))
  }
  return ($o -match '(?m)^\S+\s+device\b')
}
function GetEnforce() {
  return (& $ADB shell 'getenforce 2>/dev/null' 2>$null | Out-String).Trim()
}

if (-not (DeviceOnline)) {
  Write-Output "waiting for device (max ${DeviceWaitSec}s)..."
  for ($i = 0; $i -lt $DeviceWaitSec; $i++) {
    Start-Sleep -Seconds 1
    if (DeviceOnline) { break }
  }
}
if (-not (DeviceOnline)) { Write-Output 'device offline'; exit 2 }

for ($round = 1; $round -le 3; $round++) {
  $en = GetEnforce
  if ($en -eq 'Permissive') {
    Write-Output 'SELinux is Permissive'
    & $ADB shell 'toybox netstat -ltn 2>/dev/null | grep 45679; echo kt=$(cat /data/local/tmp/rw/kt 2>/dev/null)'
    exit 0
  }
  Write-Output "=== round $round trigger: am start dw.frag/.MainActivity (no force-stop) ==="
  & $ADB shell 'am start -n dw.frag/.MainActivity' 2>&1 | Select-Object -Last 1

  $rebooted = $false
  $deadline = (Get-Date).AddSeconds($TimeoutSec)
  while ((Get-Date) -lt $deadline) {
    Start-Sleep -Seconds 2
    if (-not (DeviceOnline)) {
      Write-Output 'device offline during W1 (race panic/reboot); waiting for reboot...'
      $rebooted = $true
      for ($i = 0; $i -lt 180; $i++) {
        Start-Sleep -Seconds 1
        if ((DeviceOnline) -and (((& $ADB shell getprop sys.boot_completed 2>$null | Out-String).Trim()) -eq '1')) { break }
      }
      break
    }
    $en = GetEnforce
    if ($en -eq 'Permissive') {
      Write-Output "SELinux is Permissive (round $round)"
      & $ADB shell 'getenforce; echo enforce=$(cat /sys/fs/selinux/enforce); toybox netstat -ltn 2>/dev/null | grep 45679; echo kt=$(cat /data/local/tmp/rw/kt 2>/dev/null); tail -n 3 /data/local/tmp/rw/boot_w1.log 2>/dev/null'
      exit 0
    }
  }
  if (-not $rebooted) { Write-Output "timeout waiting for Permissive in round $round" }
}

$en = GetEnforce
if ($en -eq 'Permissive') {
  Write-Output 'SELinux is Permissive'
  exit 0
}
Write-Output 'not Permissive after retries; tap the DWFrag icon on the phone to trigger again'
exit 1
