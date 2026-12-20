# SPDX-License-Identifier: GPL-3.0-or-later
# Interactive root shell console for the uid=0 bind shell on 127.0.0.1:45679.
# Prompt shows device-side pwd. UTF-8 I/O so Chinese output/input works.
param([int]$Port = 45679)
$ErrorActionPreference = 'Continue'
$ADB = $env:ADB
if (-not $ADB) { $ADB = 'adb' }
$localConfig = Join-Path $PSScriptRoot 'local.ps1'
if (Test-Path -LiteralPath $localConfig) { . $localConfig }
try {
  $utf8 = New-Object System.Text.UTF8Encoding($false)
  [Console]::InputEncoding = $utf8
  [Console]::OutputEncoding = $utf8
  $global:OutputEncoding = $utf8
} catch { }
if (Get-Command $ADB -ErrorAction SilentlyContinue) {
  & $ADB forward "tcp:$Port" "tcp:$Port" | Out-Null
} else {
  Write-Host ("adb not found: {0} (set ADB or scripts/local.ps1)" -f $ADB)
}
$client = New-Object System.Net.Sockets.TcpClient
try { $client.Connect('127.0.0.1', $Port) } catch {
  Write-Host ("Connect 127.0.0.1:{0} failed: {1}" -f $Port, $_.Exception.Message)
  Write-Host ("Make sure the phone is connected (not rebooted) and run: adb forward tcp:{0} tcp:{0}" -f $Port)
  exit 1
}
$stream = $client.GetStream()
$stream.ReadTimeout = 200
$latin1 = [Text.Encoding]::GetEncoding(28591)

function Invoke-RootLine([string]$cmd) {
  $rnd = Get-Random
  $m1 = "__RC_A_${rnd}__"
  $m2 = "__RC_B_${rnd}__"
  $line = $cmd + "; echo " + $m1 + "; pwd; echo " + $m2 + "`n"
  $bytes = [Text.Encoding]::UTF8.GetBytes($line)
  $stream.Write($bytes, 0, $bytes.Length)
  $stream.Flush()
  $ms = New-Object System.IO.MemoryStream
  $deadline = (Get-Date).AddSeconds(60)
  $done = $false
  while ((Get-Date) -lt $deadline -and -not $done) {
    try {
      if ($stream.DataAvailable) {
        $buf = New-Object byte[] 8192
        $n = $stream.Read($buf, 0, $buf.Length)
        if ($n -le 0) { break }
        $ms.Write($buf, 0, $n)
        $raw = $latin1.GetString($ms.ToArray())
        if ($raw.Contains($m2 + "`n") -or $raw.Contains($m2 + "`r")) { $done = $true }
      } else { Start-Sleep -Milliseconds 25 }
    } catch { }
  }
  $out = [Text.Encoding]::UTF8.GetString($ms.ToArray())
  $ms.Dispose()
  $i1 = $out.IndexOf($m1)
  $i2 = $out.IndexOf($m2)
  $res = $out
  $cwd = $null
  if ($i1 -ge 0) {
    $res = $out.Substring(0, $i1)
    if ($i2 -gt $i1) {
      $cwdRaw = $out.Substring($i1 + $m1.Length, $i2 - ($i1 + $m1.Length))
      $pw = $cwdRaw -split "`r?`n" | Where-Object { $_.Trim() -ne '' } | Select-Object -Last 1
      if ($pw) { $cwd = $pw.Trim() }
    }
  }
  return [pscustomobject]@{ Output = $res; Cwd = $cwd; Done = ($i2 -ge 0) }
}

$cwd = '/'
try {
  $init = Invoke-RootLine 'pwd'
  if ($init.Cwd) { $cwd = $init.Cwd }
} catch { }

Write-Host ("Connected to device root shell (uid=0, 127.0.0.1:{0}). Type commands and press Enter; exit/quit to quit." -f $Port)
while ($true) {
  Write-Host -NoNewline ("root@HNELI:{0}# " -f $cwd)
  $cmd = [Console]::In.ReadLine()
  if ($null -eq $cmd) { break }
  $t = $cmd.Trim()
  if ($t -eq 'exit' -or $t -eq 'quit') { break }
  if ($t -eq '') { continue }
  $r = Invoke-RootLine $cmd
  [Console]::Out.Write($r.Output)
  if ($r.Output.Length -gt 0 -and -not $r.Output.EndsWith("`n")) { [Console]::Out.WriteLine() }
  if ($r.Cwd) { $cwd = $r.Cwd }
  if (-not $r.Done) { Write-Host "[timeout waiting for command output]" }
}
$client.Close()
