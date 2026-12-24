# Builds the Windows installer with its checksum, and a portable folder with vex.exe.
# Run scripts\fetch-engines.ps1 first. The first run downloads NSIS into target\.tauri. -Output names the folder.
param([ValidatePattern('^vex-release[A-Za-z0-9-]*$')][string]$Output = 'vex-release')
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$engineFiles = @(
    'sing-box.exe', 'libcronet.dll', 'xray.exe', 'LICENSE-sing-box.txt', 'LICENSE-xray.txt',
    'rules\geoip-ir.srs', 'rules\geosite-category-ir.srs'
)
$notices = @{
    'LICENSE'                          = 'LICENSE.txt'
    'THIRD-PARTY-NOTICES.txt'          = 'THIRD-PARTY-NOTICES.txt'
    'brand\fonts\OFL-Vazirmatn.txt'    = 'OFL-Vazirmatn.txt'
}

function Invoke-Step([string]$Program, [string[]]$Arguments) {
    Write-Host "> $Program $Arguments"
    & $Program @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Program failed with exit code $LASTEXITCODE" }
}

$before = $env:VEX_SERVICE_EXE
Push-Location -LiteralPath $root
try {
    $env:VEX_SERVICE_EXE = $null
    $metadata = & cargo metadata --format-version 1 --no-deps --locked
    if ($LASTEXITCODE -ne 0) { throw 'cargo metadata failed' }
    $target = ($metadata | ConvertFrom-Json).target_directory
    $release = Join-Path $target 'release'

    # One of the tests checks the hashes of the engines that are packed below.
    Invoke-Step 'cargo' @('test', '--workspace', '--locked')
    Invoke-Step 'npm' @('test')

    Invoke-Step 'cargo' @('build', '--release', '--locked', '-p', 'vex-service', '--bin', 'vex-service')
    # Setup carries the service inside.
    $env:VEX_SERVICE_EXE = Join-Path $release 'vex-service.exe'
    Invoke-Step 'cargo' @('build', '--release', '--locked', '-p', 'vex-service', '--bin', 'vex-setup')
    $env:VEX_SERVICE_EXE = $null

    # The installer packs setup beside vex.exe. Only here, as a development build
    # has none. Not from the release folder: Tauri copies it into there.
    $stage = Join-Path $target 'vex-bundle'
    $installers = Join-Path $release 'bundle\nsis'
    foreach ($old in $stage, $installers) {
        if (Test-Path -LiteralPath $old) { Remove-Item -LiteralPath $old -Recurse -Force }
    }
    New-Item -ItemType Directory -Force -Path $stage | Out-Null
    $setup = Join-Path $stage 'vex-setup.exe'
    Copy-Item -LiteralPath (Join-Path $release 'vex-setup.exe') -Destination $setup
    $config = Join-Path $stage 'tauri.json'
    # Without the BOM that Windows PowerShell would put before the JSON.
    [IO.File]::WriteAllText($config, (@{
        bundle = @{ resources = @{ $setup.Replace('\', '/') = 'vex-setup.exe' } }
    } | ConvertTo-Json -Depth 5))
    Invoke-Step 'npm' @('run', 'tauri', '--', 'build', '--config', $config)
    $installer = @(Get-ChildItem -LiteralPath $installers -Filter '*.exe')
    if ($installer.Count -ne 1) { throw "Expected one installer in $installers" }

    $out = Join-Path $target $Output
    if (Test-Path -LiteralPath $out) { Remove-Item -LiteralPath $out -Recurse -Force }
    New-Item -ItemType Directory -Force -Path (Join-Path $out 'engines\rules') | Out-Null
    foreach ($name in 'vex.exe', 'vex-setup.exe') {
        Copy-Item -LiteralPath (Join-Path $release $name) -Destination $out
    }
    foreach ($name in $engineFiles) {
        Copy-Item -LiteralPath (Join-Path $root "engines\$name") -Destination (Join-Path $out "engines\$name")
    }
    foreach ($name in $notices.Keys) {
        Copy-Item -LiteralPath (Join-Path $root $name) -Destination (Join-Path $out $notices[$name])
    }
    Copy-Item -LiteralPath $installer[0].FullName -Destination $out
    $hash = (Get-FileHash -LiteralPath $installer[0].FullName -Algorithm SHA256).Hash.ToLower()
    [IO.File]::WriteAllText((Join-Path $out 'SHA256SUMS.txt'), "$hash  $($installer[0].Name)`n")
    Write-Host "Done: $out"
}
finally {
    $env:VEX_SERVICE_EXE = $before
    Pop-Location
}
