# SPDX-License-Identifier: GPL-3.0-or-later
param(
  [Parameter(Mandatory=$true)][string]$InKo,
  [Parameter(Mandatory=$true)][string]$KsFile,
  [Parameter(Mandatory=$true)][string]$OutKo,
  [string]$NewVermagic = 'vermagic=5.15.180-android13-8-g22a8570e0981 SMP preempt mod_unload modversions aarch64',
  [string]$OldVermagic = 'vermagic=5.15.180-android13-8-g1c54d617912d SMP preempt mod_unload modversions aarch64',
  [switch]$KeepEnforce
)
$ErrorActionPreference = 'Stop'
$bytes = [IO.File]::ReadAllBytes($InKo)
if ($bytes.Length -lt 64 -or $bytes[0] -ne 0x7F -or $bytes[4] -ne 2) { throw "$InKo is not ELF64" }
$latin1 = [Text.Encoding]::GetEncoding(28591)
$text = $latin1.GetString($bytes)

# 1) rename __ubsan_handle_cfi_check_fail_abort -> __ubsan_handle_cfi_check_fail
$old = '__ubsan_handle_cfi_check_fail_abort'
$new = '__ubsan_handle_cfi_check_fail'
$renamed = 0
$pos = 0
while (($pos = $text.IndexOf($old, $pos)) -ge 0) {
  $nb = [Text.Encoding]::ASCII.GetBytes($new)
  [Array]::Copy($nb, 0, $bytes, $pos, $nb.Length)
  for ($k = $nb.Length; $k -lt $old.Length; $k++) { $bytes[$pos + $k] = 0 }
  $renamed++
  $pos += $old.Length
}

# 2) patch vermagic in .modinfo
$oldV = [Text.Encoding]::ASCII.GetBytes($OldVermagic)
$newV = [Text.Encoding]::ASCII.GetBytes($NewVermagic)
if ($oldV.Length -ne $newV.Length) { throw "vermagic length mismatch: old=$($oldV.Length) new=$($newV.Length)" }
$vfound = 0
$pos = 0
while (($pos = $text.IndexOf($OldVermagic, $pos)) -ge 0) {
  [Array]::Copy($newV, 0, $bytes, $pos, $newV.Length)
  $vfound++
  $pos += $OldVermagic.Length
}
if ($vfound -eq 0) { throw 'old vermagic not found' }

# 2b) by default skip the late-load SELinux enforce block in init_module:
# ldrb w8,[x20]; cbz w8,enforce_block  ->  ldrb w8,[x20]; b return_path
$enforceSkipped = 0
if (-not $KeepEnforce) {
  $needle = -join ([char[]]@(0x88, 0x02, 0x40, 0x39, 0x48, 0x01, 0x00, 0x34))
  $hit = $text.IndexOf($needle)
  $hit2 = if ($hit -ge 0) { $text.IndexOf($needle, $hit + 1) } else { -1 }
  if ($hit -lt 0 -or $hit2 -ge 0) {
    throw "cannot uniquely locate SELinux enforce branch (first=$hit second=$hit2)"
  }
  [Array]::Copy([byte[]]@(0x01, 0x00, 0x00, 0x14), 0, $bytes, $hit + 4, 4)
  $enforceSkipped = 1
}

# 3) parse ELF section table
$shoff = [int][BitConverter]::ToUInt64($bytes, 0x28)
$shentsize = [int][BitConverter]::ToUInt16($bytes, 0x3A)
$shnum = [int][BitConverter]::ToUInt16($bytes, 0x3C)
$shstrndx = [int][BitConverter]::ToUInt16($bytes, 0x3E)
$shstrOff = [int][BitConverter]::ToUInt64($bytes, $shoff + $shstrndx * $shentsize + 0x18)
$shstrSize = [int][BitConverter]::ToUInt64($bytes, $shoff + $shstrndx * $shentsize + 0x20)
$shstr = $latin1.GetString($bytes, $shstrOff, $shstrSize)

$symOff = -1; $symSize = 0; $symEnt = 24; $strOff = -1; $strSize = 0
for ($i = 0; $i -lt $shnum; $i++) {
  $b = $shoff + $i * $shentsize
  $nmOff = [int][BitConverter]::ToUInt32($bytes, $b)
  if ($nmOff -le 0 -or $nmOff -ge $shstr.Length) { continue }
  $end = $shstr.IndexOf([char]0, $nmOff)
  if ($end -lt 0) { continue }
  $nm = $shstr.Substring($nmOff, $end - $nmOff)
  if ($nm -eq '.symtab') {
    $symOff = [int][BitConverter]::ToUInt64($bytes, $b + 0x18)
    $symSize = [int][BitConverter]::ToUInt64($bytes, $b + 0x20)
    $ent = [int][BitConverter]::ToUInt64($bytes, $b + 0x38)
    if ($ent -gt 0) { $symEnt = $ent }
  } elseif ($nm -eq '.strtab') {
    $strOff = [int][BitConverter]::ToUInt64($bytes, $b + 0x18)
    $strSize = [int][BitConverter]::ToUInt64($bytes, $b + 0x20)
  }
}
if ($symOff -lt 0 -or $strOff -lt 0) { throw '.symtab/.strtab not found' }
$strs = $latin1.GetString($bytes, $strOff, $strSize)

# 4) collect undefined symbols
$symCount = [int]($symSize / $symEnt)
$undefIdx = New-Object 'System.Collections.Generic.List[int]'
$undefName = @{}
$want = @{}
for ($n = 0; $n -lt $symCount; $n++) {
  $b = $symOff + $n * $symEnt
  $nmOff = [int][BitConverter]::ToUInt32($bytes, $b)
  $shndx = [int][BitConverter]::ToUInt16($bytes, $b + 6)
  if ($shndx -ne 0 -or $nmOff -eq 0) { continue }
  $end = $strs.IndexOf([char]0, $nmOff)
  if ($end -lt 0) { $end = $strs.Length }
  $nm = $strs.Substring($nmOff, $end - $nmOff)
  $undefIdx.Add($n)
  $undefName[$n] = $nm
  $want[$nm] = $true
}

# 5) read kallsyms
$addr = @{}
$hit = 0
$need = $want.Count
$lines = [IO.File]::ReadAllLines($KsFile)
foreach ($ln in $lines) {
  if ($ln.Length -lt 6) { continue }
  $s1 = $ln.IndexOf(' ')
  if ($s1 -le 0) { continue }
  $s2 = $ln.IndexOf(' ', $s1 + 1)
  if ($s2 -lt 0) { continue }
  $s3 = $ln.IndexOf(' ', $s2 + 1)
  if ($s3 -gt 0) { $nm = $ln.Substring($s2 + 1, $s3 - $s2 - 1) } else { $nm = $ln.Substring($s2 + 1) }
  if ($nm.Length -eq 0 -or -not $want.ContainsKey($nm)) { continue }
  if ($addr.ContainsKey($nm)) { continue }
  $hex = $ln.Substring(0, $s1)
  $v = [uint64]0
  if (-not [uint64]::TryParse($hex, [Globalization.NumberStyles]::HexNumber, $null, [ref]$v)) { continue }
  if ($v -eq 0) { continue }
  $addr[$nm] = $v; $hit++
  if ($hit -ge $need) { break }
}

# 6) patch undef symbols to SHN_ABS absolute address
$resolved = 0
$missing = New-Object 'System.Collections.Generic.List[string]'
foreach ($n in $undefIdx) {
  $nm = $undefName[$n]
  if (-not $addr.ContainsKey($nm)) { $missing.Add($nm); continue }
  $b = $symOff + $n * $symEnt
  $bytes[$b + 6] = 0xF1
  $bytes[$b + 7] = 0xFF
  $v = [BitConverter]::GetBytes([uint64]$addr[$nm])
  [Array]::Copy($v, 0, $bytes, $b + 8, 8)
  $resolved++
}

[IO.File]::WriteAllBytes($OutKo, $bytes)
Write-Output ("ubsan_renamed={0} vermagic_patched={1} enforce_skipped={2} undef={3} resolved={4} missing={5} wrote={6}" -f $renamed, $vfound, $enforceSkipped, $undefIdx.Count, $resolved, $missing.Count, $bytes.Length)
if ($missing.Count -gt 0) {
  Write-Output ("missing symbols ({0}): {1}" -f $missing.Count, (($missing | Select-Object -First 30) -join ', '))
}
Get-FileHash -LiteralPath $OutKo -Algorithm SHA256 | ForEach-Object { "sha256=" + $_.Hash.ToLower() }
