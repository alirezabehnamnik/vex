# Signs what build-release.ps1 and build-android.ps1 made for the updater, and writes latest.json.
# Puts every file of a GitHub release into one folder. Upload them all under the tag v<version>.
# Needs TAURI_SIGNING_PRIVATE_KEY_PATH, and TAURI_SIGNING_PRIVATE_KEY_PASSWORD if the key has one.
# -Windows, -Android and -Output name folders in the cargo target.
param(
    [ValidatePattern('^vex-release[A-Za-z0-9-]*$')][string]$Windows = 'vex-release',
    [ValidatePattern('^vex-android[A-Za-z0-9-]*$')][string]$Android = 'vex-android',
    [ValidatePattern('^vex-publish[A-Za-z0-9-]*$')][string]$Output = 'vex-publish',
    [string]$Notes = ''
)
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
if (-not $env:TAURI_SIGNING_PRIVATE_KEY_PATH) { throw 'Set TAURI_SIGNING_PRIVATE_KEY_PATH to the private key file.' }

Push-Location -LiteralPath $root
try {
    $metadata = & cargo metadata --format-version 1 --no-deps --locked
    if ($LASTEXITCODE -ne 0) { throw 'cargo metadata failed' }
    $target = ($metadata | ConvertFrom-Json).target_directory
    $version = (Get-Content -LiteralPath 'src-tauri\tauri.conf.json' -Raw | ConvertFrom-Json).version
    $files = [ordered]@{
        'windows-x86_64'  = Join-Path $target "$Windows\Vex_${version}_x64-setup.exe"
        'android-aarch64' = Join-Path $target "$Android\Vex_${version}_android-arm64.apk"
    }

    $out = Join-Path $target $Output
    if (Test-Path -LiteralPath $out) { Remove-Item -LiteralPath $out -Recurse -Force }
    New-Item -ItemType Directory -Force -Path $out | Out-Null

    $sign = @('node_modules\@tauri-apps\cli\tauri.js', 'signer', 'sign', '--app-version', $version)
    # Without this it would ask for the password.
    if (-not $env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD) { $sign += '--password=' }
    $platforms = [ordered]@{}
    $sums = ''
    foreach ($system in $files.Keys) {
        Copy-Item -LiteralPath $files[$system] -Destination $out
        $file = Join-Path $out (Split-Path -Leaf $files[$system])
        & node ($sign + $file) | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Could not sign $file" }
        $name = Split-Path -Leaf $file
        $platforms[$system] = [ordered]@{
            signature = [IO.File]::ReadAllText("$file.sig").Trim()
            url       = "https://github.com/alirezabehnamnik/vex/releases/download/v$version/$name"
        }
        $sums += "$((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLower())  $name`n"
    }
    $latest = [ordered]@{
        version   = $version
        notes     = $Notes
        pub_date  = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
        platforms = $platforms
    }
    # Without the BOM that Windows PowerShell would put before the JSON.
    [IO.File]::WriteAllText((Join-Path $out 'latest.json'), ($latest | ConvertTo-Json -Depth 5))
    [IO.File]::WriteAllText((Join-Path $out 'SHA256SUMS.txt'), $sums)
    Write-Host "Done: $out"
}
finally {
    Pop-Location
}
