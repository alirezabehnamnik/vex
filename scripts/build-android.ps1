# Builds the Android app: one arm64 APK, signed with this PC's debug key.
# Needs Android SDK platform 36, build-tools 36.0.0, NDK 28.0.13004108, JDK 21, Rust target aarch64-linux-android and the files of scripts\fetch-engines.ps1.
# -Downloads is the folder with out\libbox.aar and xray\Xray-android-arm64-v8a.zip (official v26.12.22).
# -Output names the folder in the cargo target.
param(
    [ValidatePattern('^vex-android[A-Za-z0-9-]*$')][string]$Output = 'vex-android',
    [string]$Downloads = $(if ($env:VEX_ANDROID_DL) { $env:VEX_ANDROID_DL } else { Join-Path (Split-Path -Parent $PSScriptRoot) '.android-dl' }),
    [string]$Sdk = $env:ANDROID_HOME,
    [string]$Jdk = $env:JAVA_HOME,
    [string]$GradleHome = $(if ($env:GRADLE_USER_HOME) { $env:GRADLE_USER_HOME } else { Join-Path $HOME '.gradle' }),
    # Change it if you build libbox yourself (scripts/build-libbox.sh).
    [string]$LibboxSha256 = 'c8df0ce7a451811d10eb8f1a5ded76086d7276d057709c1e86623c4f404b0c01'
)
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$app = Join-Path $root 'src-tauri\gen\android\app'
$libbox = Join-Path $Downloads 'out\libbox.aar'
$xrayZip = Join-Path $Downloads 'xray\Xray-android-arm64-v8a.zip'
$hashes = @{
    $libbox                                            = $LibboxSha256
    $xrayZip                                           = 'ba5dd0993cb79f43f061cdc786d1b01bd7476782696d787b4e43388daf129373'
    (Join-Path $root 'engines\rules\geoip-ir.srs')            = 'af643c7985f21f13fb2e2ea3876e915af3564fcad5ddd62688f1b55b50fb11b8'
    (Join-Path $root 'engines\rules\geosite-category-ir.srs') = '1466772407db3baad2ad3ecfcb9d020ff428c91cc4a57f27d1c207c4594dfb19'
}
$assets = @{
    'engines\rules\geoip-ir.srs'            = 'rules\geoip-ir.srs'
    'engines\rules\geosite-category-ir.srs' = 'rules\geosite-category-ir.srs'
    'engines\LICENSE-sing-box.txt'          = 'LICENSE-sing-box.txt'
    'engines\LICENSE-xray.txt'              = 'LICENSE-xray.txt'
    'LICENSE'                               = 'LICENSE.txt'
    'THIRD-PARTY-NOTICES.txt'               = 'THIRD-PARTY-NOTICES.txt'
    'brand\fonts\OFL-Vazirmatn.txt'         = 'OFL-Vazirmatn.txt'
}

function Invoke-Step([string]$Program, [string[]]$Arguments) {
    Write-Host "> $Program $Arguments"
    & $Program @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Program failed with exit code $LASTEXITCODE" }
}

foreach ($file in $hashes.Keys) {
    $actual = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash
    if ($actual -ne $hashes[$file]) {
        throw "SHA-256 mismatch for ${file}: expected $($hashes[$file]), got $($actual.ToLower())"
    }
}

$ndk = Join-Path $Sdk 'ndk\28.0.13004108'
$environment = @{
    JAVA_HOME        = $Jdk
    ANDROID_HOME     = $Sdk
    NDK_HOME         = $ndk
    ANDROID_NDK_HOME = $ndk
    GRADLE_USER_HOME = $GradleHome
}
$before = @{ VEX_ANDROID_BUILD = $env:VEX_ANDROID_BUILD }
foreach ($name in $environment.Keys) { $before[$name] = [Environment]::GetEnvironmentVariable($name) }

Push-Location -LiteralPath $root
try {
    $metadata = & cargo metadata --format-version 1 --no-deps --locked
    if ($LASTEXITCODE -ne 0) { throw 'cargo metadata failed' }
    $target = ($metadata | ConvertFrom-Json).target_directory
    foreach ($name in $environment.Keys) { [Environment]::SetEnvironmentVariable($name, $environment[$name]) }
    # Gradle's output goes beside Rust's instead of into the repository.
    $env:VEX_ANDROID_BUILD = Join-Path $target 'android'

    # What Gradle packs. Not in engines\, which goes into the Windows installer whole.
    $engines = Join-Path $app 'engines'
    if (Test-Path -LiteralPath $engines) { Remove-Item -LiteralPath $engines -Recurse -Force }
    $libraries = Join-Path $engines 'jniLibs\arm64-v8a'
    New-Item -ItemType Directory -Force -Path $libraries, (Join-Path $engines 'assets\rules') | Out-Null
    Copy-Item -LiteralPath $libbox -Destination $engines
    foreach ($name in $assets.Keys) {
        Copy-Item -LiteralPath (Join-Path $root $name) -Destination (Join-Path $engines "assets\$($assets[$name])")
    }
    # Android unpacks only files with the name of a library, and runs programs only
    # from there.
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [IO.Compression.ZipFile]::OpenRead($xrayZip)
    try {
        [IO.Compression.ZipFileExtensions]::ExtractToFile($zip.GetEntry('xray'), (Join-Path $libraries 'libxray.so'))
    }
    finally { $zip.Dispose() }

    $apks = Join-Path $env:VEX_ANDROID_BUILD 'app\outputs\apk'
    if (Test-Path -LiteralPath $apks) { Remove-Item -LiteralPath $apks -Recurse -Force }
    Invoke-Step 'npm' @('run', 'tauri', '--', 'android', 'build', '--apk', '--target', 'aarch64', '--ci')
    $built = @(Get-ChildItem -LiteralPath $apks -Filter '*.apk' -Recurse)
    if ($built.Count -ne 1) { throw "Expected one APK in $apks" }

    # Newer phones have memory pages of 16 KB.
    $tools = Join-Path $Sdk 'build-tools\36.0.0'
    Invoke-Step (Join-Path $tools 'zipalign.exe') @('-c', '-P', '16', '4', $built[0].FullName)
    Invoke-Step (Join-Path $tools 'apksigner.bat') @('verify', $built[0].FullName)

    $version = (Get-Content -LiteralPath 'src-tauri\tauri.conf.json' -Raw | ConvertFrom-Json).version
    $name = "Vex_${version}_arm64-debugkey.apk"
    $out = Join-Path $target $Output
    if (Test-Path -LiteralPath $out) { Remove-Item -LiteralPath $out -Recurse -Force }
    New-Item -ItemType Directory -Force -Path $out | Out-Null
    Copy-Item -LiteralPath $built[0].FullName -Destination (Join-Path $out $name)
    $hash = (Get-FileHash -LiteralPath $built[0].FullName -Algorithm SHA256).Hash.ToLower()
    [IO.File]::WriteAllText((Join-Path $out 'SHA256SUMS.txt'), "$hash  $name`n")
    Write-Host "Done: $out\$name"
}
finally {
    foreach ($name in $before.Keys) { [Environment]::SetEnvironmentVariable($name, $before[$name]) }
    Pop-Location
}
