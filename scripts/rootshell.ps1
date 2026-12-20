# SPDX-License-Identifier: GPL-3.0-or-later
param([string]$Cmd, [int]$Port = 45679, [int]$TimeoutMs = 6000)
$ErrorActionPreference = 'Continue'
$ADB = $env:ADB
if (-not $ADB) { $ADB = 'adb' }
$localConfig = Join-Path $PSScriptRoot 'local.ps1'
if (Test-Path -LiteralPath $localConfig) { . $localConfig }
if (-not (Get-Command $ADB -ErrorAction SilentlyContinue)) { Write-Output "adb not found: $ADB"; exit 1 }
try {
  $utf8 = New-Object System.Text.UTF8Encoding($false)
  [Console]::InputEncoding = $utf8
  [Console]::OutputEncoding = $utf8
  $global:OutputEncoding = $utf8
} catch { }
& $ADB forward "tcp:$Port" "tcp:$Port" | Out-Null
$client = New-Object System.Net.Sockets.TcpClient
try { $client.Connect('127.0.0.1', $Port) } catch { Write-Output "ROOTSHELL_CONNECT_FAIL: $_"; exit 1 }
$stream = $client.GetStream()
$stream.ReadTimeout = 1500
$mark = '__RW_END_' + (Get-Random) + '__'
$line = $Cmd + "; echo " + $mark + "`n"
$bytes = [Text.Encoding]::UTF8.GetBytes($line)
$stream.Write($bytes, 0, $bytes.Length)
$stream.Flush()
$ms = New-Object System.IO.MemoryStream
$latin1 = [Text.Encoding]::GetEncoding(28591)
$buf = New-Object byte[] 16384
$deadline = (Get-Date).AddMilliseconds($TimeoutMs)
$done = $false
while ((Get-Date) -lt $deadline -and -not $done) {
  try {
    if ($stream.DataAvailable) {
      $n = $stream.Read($buf, 0, $buf.Length)
      if ($n -le 0) { break }
      $ms.Write($buf, 0, $n)
      $raw = $latin1.GetString($ms.ToArray())
      if ($raw.Contains($mark + "`n") -or $raw.Contains($mark + "`r")) { $done = $true }
    } else { Start-Sleep -Milliseconds 25 }
  } catch { break }
}
$out = [Text.Encoding]::UTF8.GetString($ms.ToArray())
$ms.Dispose()
$i = $out.IndexOf($mark)
if ($i -ge 0) { $out = $out.Substring(0, $i) }
[Console]::Out.Write(($out -replace "`0", ''))
$client.Close()
