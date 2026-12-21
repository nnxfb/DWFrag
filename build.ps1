# SPDX-License-Identifier: GPL-3.0-or-later
# DWFrag / DirtyFrag one-shot build script.
# Toolchain paths and signing credentials come from environment variables or
# the gitignored build.local.ps1 next to this script. See README.md.
param(
  [switch]$Clean
)

$ErrorActionPreference = "Continue"

# ---- Local configuration (overridden by build.local.ps1 when present) ----
$NDK = $env:ANDROID_NDK
if (-not $NDK) { $NDK = $env:ANDROID_NDK_HOME }
$BT = $env:ANDROID_BUILD_TOOLS
$AJ = $env:ANDROID_JAR
$JDK = $env:DW_JDK_BIN
if (-not $JDK -and $env:JAVA_HOME) { $JDK = Join-Path $env:JAVA_HOME "bin" }
$WSL_NDK = $env:GHOSTLOCK_NDK
$KS_PASS = $env:DW_KEYSTORE_PASS
$KS_ALIAS = $env:DW_KEY_ALIAS
if (-not $KS_ALIAS) { $KS_ALIAS = "dw" }

$LOCAL_CONFIG = Join-Path $PSScriptRoot "build.local.ps1"
if (Test-Path -LiteralPath $LOCAL_CONFIG) {
  . $LOCAL_CONFIG
}

function Require-Dir {
  param([string]$Name, [string]$Path, [string]$Hint)
  if ([string]::IsNullOrWhiteSpace($Path) -or -not (Test-Path -LiteralPath $Path -PathType Container)) {
    throw "$Name is not configured or missing: '$Path'. $Hint"
  }
}

function Require-File {
  param([string]$Name, [string]$Path, [string]$Hint)
  if ([string]::IsNullOrWhiteSpace($Path) -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) {
    throw "$Name is not configured or missing: '$Path'. $Hint"
  }
}

function Copy-IfChanged {
  param([string]$Source, [string]$Destination)
  if (Test-Path -LiteralPath $Destination) {
    $srcHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $Source).Hash
    $dstHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $Destination).Hash
    if ($srcHash -eq $dstHash) { return $false }
  }
  Copy-Item -LiteralPath $Source -Destination $Destination -Force
  return $true
}

$CONFIG_HINT = "Create build.local.ps1 (gitignored) or set the matching environment variable; see README.md."
Require-Dir  "ANDROID_NDK"         $NDK $CONFIG_HINT
Require-File "ANDROID_JAR"         $AJ  $CONFIG_HINT
Require-Dir  "ANDROID_BUILD_TOOLS" $BT  $CONFIG_HINT
Require-Dir  "JDK bin directory"   $JDK $CONFIG_HINT
if ([string]::IsNullOrEmpty($KS_PASS)) {
  throw "Keystore password is not configured. Set DW_KEYSTORE_PASS or `$KS_PASS in build.local.ps1."
}
if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
  throw "node was not found in PATH."
}

# ---- Toolchain ----
$TOOLCHAIN = Join-Path $NDK "toolchains\llvm\prebuilt\windows-x86_64"
$LLVM_BIN = Join-Path $TOOLCHAIN "bin"
$CC = Join-Path $LLVM_BIN "aarch64-linux-android29-clang.cmd"
Require-File "NDK clang"     $CC $CONFIG_HINT
Require-File "ld.lld"        (Join-Path $LLVM_BIN "ld.lld.exe") $CONFIG_HINT
Require-File "llvm-objcopy"  (Join-Path $LLVM_BIN "llvm-objcopy.exe") $CONFIG_HINT
Require-File "javac"         (Join-Path $JDK "javac.exe") $CONFIG_HINT
Require-File "java"          (Join-Path $JDK "java.exe") $CONFIG_HINT
Require-File "keytool"       (Join-Path $JDK "keytool.exe") $CONFIG_HINT
Require-File "aapt2"         (Join-Path $BT "aapt2.exe") $CONFIG_HINT
Require-File "zipalign"      (Join-Path $BT "zipalign.exe") $CONFIG_HINT
Require-File "d8.jar"        (Join-Path $BT "lib\d8.jar") $CONFIG_HINT
Require-File "apksigner.jar" (Join-Path $BT "lib\apksigner.jar") $CONFIG_HINT

# ---- Project paths ----
$PROJECT   = $PSScriptRoot
$SRC_A     = Join-Path $PROJECT "src\android"
$SRC_BACKEND = Join-Path $PROJECT "src\core\session\backend"
$SRC_DF      = Join-Path $SRC_BACKEND "cve_2026_43284"
$SRC_S       = Join-Path $SRC_DF "payloads"
$SRC_O       = Join-Path $PROJECT "src\ondevice"
$SRC_G     = Join-Path $PROJECT "src\core"
$BUILD     = Join-Path $PROJECT "build"
$DIST      = Join-Path $PROJECT "dist\apk"
$DIST_SC   = Join-Path $PROJECT "dist\shellcode"
$DIST_OD   = Join-Path $PROJECT "dist\ondevice"
$KEYS      = Join-Path $PROJECT "keys"

if ($Clean) {
  Remove-Item -Recurse -Force $BUILD, $DIST, $DIST_SC, $DIST_OD -ErrorAction SilentlyContinue
}
New-Item -ItemType Directory -Force -Path $BUILD, "$BUILD\lib\arm64-v8a", "$BUILD\apk", "$BUILD\classes", "$BUILD\dex", $DIST, $DIST_SC, $DIST_OD, $KEYS | Out-Null

Write-Output "== [1/9] shellcode"
$shellBin = Join-Path $BUILD "shell.bin"
$needShellcode = $true
if (Test-Path -LiteralPath $shellBin) {
  $payloadFiles = @(Get-ChildItem -LiteralPath $SRC_S -Recurse -File -ErrorAction SilentlyContinue)
  if ($payloadFiles.Count -gt 0) {
    $outTime = (Get-Item -LiteralPath $shellBin).LastWriteTimeUtc
    $newest = ($payloadFiles | ForEach-Object { $_.LastWriteTimeUtc } | Measure-Object -Maximum).Maximum
    if ($outTime -ge $newest) { $needShellcode = $false }
  }
}
if ($needShellcode) {
  & $CC -c "$SRC_S\entry.S" -o "$BUILD\entry.o"
  if ($LASTEXITCODE -ne 0) { throw "shellcode entry compile failed" }
  & $CC -c "$SRC_S\init.S" -o "$BUILD\init.o"
  if ($LASTEXITCODE -ne 0) { throw "shellcode init compile failed" }
  & "$LLVM_BIN\ld.lld.exe" -T "$SRC_S\link.ld" -e entry -o "$BUILD\shell.elf" "$BUILD\entry.o" "$BUILD\init.o"
  if ($LASTEXITCODE -ne 0) { throw "shellcode link failed" }
  & "$LLVM_BIN\llvm-objcopy.exe" -O binary "$BUILD\shell.elf" "$BUILD\shell.bin"
  if ($LASTEXITCODE -ne 0) { throw "shellcode objcopy failed" }
} else {
  Write-Output "shell.bin up to date; skipping compile/link"
}
[void](Copy-IfChanged "$BUILD\shell.bin" "$DIST_SC\shell.bin")
[void](Copy-IfChanged "$BUILD\shell.bin" "$DIST_SC\sc_blob.bin")
[void](Copy-IfChanged "$BUILD\shell.bin" "$BUILD\sc_blob.bin")
Get-Item "$DIST_SC\shell.bin" | Select-Object Name, Length

Write-Output "== [2/9] profile json -> bin"
$profileJson = Join-Path $PROJECT "profile\ELI-AN00_Android16_5.15.180-android13-8-g22a8570e0981.json"
$profileBin = Join-Path $DIST_OD "ELI-AN00_Android16_5.15.180-android13-8-g22a8570e0981.bin"
$profileGen = Join-Path $PROJECT "scripts\gen_profile_v2.js"
$needProfile = $true
if (Test-Path -LiteralPath $profileBin) {
  $outTime = (Get-Item -LiteralPath $profileBin).LastWriteTimeUtc
  $inputTimes = @($profileJson, $profileGen) | Where-Object { Test-Path -LiteralPath $_ } |
                ForEach-Object { (Get-Item -LiteralPath $_).LastWriteTimeUtc }
  if (@($inputTimes).Count -eq 2) {
    $newest = ($inputTimes | Measure-Object -Maximum).Maximum
    if ($outTime -ge $newest) { $needProfile = $false }
  }
}
if ($needProfile) {
  & node $profileGen $profileJson $profileBin
  if ($LASTEXITCODE -ne 0) { throw "profile generate failed" }
} else {
  Write-Output "profile bin up to date; skipping"
}
Get-Item $profileBin | Select-Object Name, Length

Write-Output "== [3/9] on-device boot script"
[void](Copy-IfChanged "$SRC_O\boot_w1.sh" "$DIST_OD\boot_w1.sh")
Get-Item "$DIST_OD\boot_w1.sh" | Select-Object Name, Length

Write-Output "== [4/9] GhostLock (libghostlock.so, WSL)"
if (-not (Test-Path -LiteralPath "$SRC_G\main.cpp")) {
  throw "GhostLock source missing: $SRC_G\main.cpp"
}
$ghostlockScript = Join-Path $PROJECT "scripts\build-ghostlock-wsl.sh"
$ghostlockOut = Join-Path $DIST_OD "libghostlock.so"
$needGhostlock = $true
if ((Test-Path -LiteralPath $ghostlockOut) -and (Test-Path -LiteralPath $ghostlockScript)) {
  $outTime = (Get-Item -LiteralPath $ghostlockOut).LastWriteTimeUtc
  $ghostlockInputs = @((Get-Item -LiteralPath $ghostlockScript)) +
                     @(Get-ChildItem -LiteralPath $SRC_G -Recurse -File |
                       Where-Object { $_.FullName -notmatch '\\session\\backend\\cve_2026_43284' })
  $srcTimes = @($ghostlockInputs | ForEach-Object { $_.LastWriteTimeUtc })
  $newest = ($srcTimes | Measure-Object -Maximum).Maximum
  if ($outTime -ge $newest) { $needGhostlock = $false }
}
if ($needGhostlock) {
  $wslScript = (@(& wsl.exe -e wslpath -a "$ghostlockScript" 2>$null) | Select-Object -First 1)
  if (-not $wslScript) { throw "wslpath failed for $ghostlockScript" }
  if ($WSL_NDK) {
    & wsl.exe -e env "GHOSTLOCK_NDK=$WSL_NDK" bash $wslScript.Trim()
  } else {
    & wsl.exe -e bash $wslScript.Trim()
  }
  if ($LASTEXITCODE -ne 0) { throw "GhostLock build failed" }
} else {
  Write-Output "libghostlock.so is up to date; skipping WSL rebuild"
}
[void](Copy-IfChanged "$DIST_OD\libghostlock.so" "$BUILD\lib\arm64-v8a\libghostlock.so")
Get-Item "$DIST_OD\libghostlock.so" | Select-Object Name, Length

Write-Output "== [5/9] DirtyFrag backend (libdirtyfrag.so)"
$dirtyFragSources = @(
  "$SRC_BACKEND\cve_2026_43284_backend.c",
  "$SRC_DF\dirtyfrag_procedure.c",
  "$SRC_DF\dirtyfrag_runtime.c",
  "$SRC_DF\xfrm_page_cache_writer.c",
  "$SRC_DF\elf64_aarch64.c",
  "$SRC_DF\hook_planner.c",
  "$SRC_DF\init_payload_builder.c",
  "$SRC_DF\patch_transaction.c"
)
Push-Location $BUILD
try {
  & $CC -O2 -static -fno-stack-protector -fomit-frame-pointer -I "$SRC_BACKEND" -I "$SRC_DF" -I "$BUILD" `
    -o "$BUILD\libdirtyfrag.so" @dirtyFragSources "-Wl,-z,max-page-size=16384"
  if ($LASTEXITCODE -ne 0) { throw "DirtyFrag build failed" }
} finally {
  Pop-Location
}
[void](Copy-IfChanged "$BUILD\libdirtyfrag.so" "$DIST_OD\libdirtyfrag.so")
[void](Copy-IfChanged "$BUILD\libdirtyfrag.so" "$BUILD\lib\arm64-v8a\libdirtyfrag.so")
Get-Item "$DIST_OD\libdirtyfrag.so" | Select-Object Name, Length

Write-Output "== [6/9] javac"
$javaFiles = @(Get-ChildItem "$SRC_A" -Filter "*.java" | ForEach-Object { $_.FullName })
$javacStamp = Join-Path $BUILD "classes\.javac.stamp"
$needJavac = $true
if ((Test-Path -LiteralPath $javacStamp) -and $javaFiles.Count -gt 0) {
  $stampTime = (Get-Item -LiteralPath $javacStamp).LastWriteTimeUtc
  $newestJava = ($javaFiles | ForEach-Object { (Get-Item -LiteralPath $_).LastWriteTimeUtc } | Measure-Object -Maximum).Maximum
  if ($stampTime -ge $newestJava) { $needJavac = $false }
}
if ($needJavac) {
  Remove-Item -Recurse -Force "$BUILD\classes" -ErrorAction SilentlyContinue
  New-Item -ItemType Directory -Force -Path "$BUILD\classes" | Out-Null
  & "$JDK\javac.exe" --release 11 -encoding UTF-8 -classpath $AJ -d "$BUILD\classes" $javaFiles
  if ($LASTEXITCODE -ne 0) { throw "javac failed" }
  New-Item -ItemType File -Force -Path $javacStamp | Out-Null
} else {
  Write-Output "javac up to date; skipping"
}

Write-Output "== [7/9] d8"
$dexFile = Join-Path $BUILD "dex\classes.dex"
$needD8 = $true
if (Test-Path -LiteralPath $dexFile) {
  $dexTime = (Get-Item -LiteralPath $dexFile).LastWriteTimeUtc
  $classTimes = @(Get-ChildItem "$BUILD\classes" -Recurse -Filter "*.class" -ErrorAction SilentlyContinue |
                  ForEach-Object { $_.LastWriteTimeUtc })
  if ($classTimes.Count -gt 0) {
    $newestClass = ($classTimes | Measure-Object -Maximum).Maximum
    if ($dexTime -ge $newestClass) { $needD8 = $false }
  }
}
if ($needD8) {
  Remove-Item -Force "$BUILD\dex\*" -ErrorAction SilentlyContinue
  $classes = Get-ChildItem "$BUILD\classes" -Recurse -Filter "*.class" | ForEach-Object { $_.FullName }
  & "$JDK\java.exe" -cp "$BT\lib\d8.jar" com.android.tools.r8.D8 --release --min-api 29 --lib $AJ --output "$BUILD\dex" $classes
  if ($LASTEXITCODE -ne 0) { throw "d8 failed" }
  Get-ChildItem "$BUILD\dex" | Select-Object Name, Length
} else {
  Write-Output "classes.dex up to date; skipping d8"
}

$apkOut = Join-Path $DIST "dwfrag.apk"
$apkInputs = @(
  "$BUILD\dex\classes.dex",
  "$SRC_A\AndroidManifest.xml",
  "$BUILD\lib\arm64-v8a\libdirtyfrag.so",
  "$BUILD\lib\arm64-v8a\libghostlock.so",
  (Join-Path $KEYS "dw.jks")
)
$needApk = $true
if (Test-Path -LiteralPath $apkOut) {
  $missing = @($apkInputs | Where-Object { -not (Test-Path -LiteralPath $_) })
  if ($missing.Count -eq 0) {
    $apkTime = (Get-Item -LiteralPath $apkOut).LastWriteTimeUtc
    $newestInput = ($apkInputs | ForEach-Object { (Get-Item -LiteralPath $_).LastWriteTimeUtc } | Measure-Object -Maximum).Maximum
    if ($apkTime -ge $newestInput) { $needApk = $false }
  }
}
if (-not $needApk) {
  Write-Output "== [8/9]-[9/9] APK up to date; skipping package/sign"
  Get-Item -LiteralPath $apkOut | Select-Object FullName, Length
} else {
  Write-Output "== [8/9] package APK"
  & "$BT\aapt2.exe" link -o "$BUILD\apk\base.apk" -I $AJ --manifest "$SRC_A\AndroidManifest.xml"
  if ($LASTEXITCODE -ne 0) { throw "aapt2 link failed" }
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  $zip = [IO.Compression.ZipFile]::Open("$BUILD\apk\base.apk", 'Update')
  try {
    [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, "$BUILD\dex\classes.dex", "classes.dex", [IO.Compression.CompressionLevel]::Optimal)
    [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, "$BUILD\lib\arm64-v8a\libdirtyfrag.so", "lib/arm64-v8a/libdirtyfrag.so", [IO.Compression.CompressionLevel]::Optimal)
    [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, "$BUILD\lib\arm64-v8a\libghostlock.so", "lib/arm64-v8a/libghostlock.so", [IO.Compression.CompressionLevel]::Optimal)
  } finally {
    $zip.Dispose()
  }
  & "$BT\zipalign.exe" -p -f 4 "$BUILD\apk\base.apk" "$BUILD\apk\aligned.apk"
  if ($LASTEXITCODE -ne 0) { throw "zipalign failed" }

  Write-Output "== [9/9] sign APK"
  $ks = Join-Path $KEYS "dw.jks"
  if (-not (Test-Path -LiteralPath $ks)) {
    & "$JDK\keytool.exe" -genkeypair -keystore $ks -storepass $KS_PASS -keypass $KS_PASS -alias $KS_ALIAS -keyalg RSA -keysize 2048 -validity 3650 -dname "CN=dw"
    if ($LASTEXITCODE -ne 0) { throw "keytool failed" }
  }
  & "$JDK\java.exe" -jar "$BT\lib\apksigner.jar" sign --ks $ks --ks-pass "pass:$KS_PASS" --key-pass "pass:$KS_PASS" --ks-key-alias $KS_ALIAS --out "$apkOut" "$BUILD\apk\aligned.apk"
  if ($LASTEXITCODE -ne 0) { throw "apksigner failed" }
  & "$JDK\java.exe" -jar "$BT\lib\apksigner.jar" verify --verbose "$apkOut" | Select-Object -First 8
  Get-Item -LiteralPath $apkOut | Select-Object FullName, Length
}
