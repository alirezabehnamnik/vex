# Downloads the pinned engine releases into engines\ and the Iranian rule files into engines\rules\.
# Every file is checked against its SHA-256. To update an engine, change its version and hash.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue' # the progress bar makes downloads very slow in 5.1
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$engines = @(
    @{
        Name  = 'xray'
        Url   = 'https://github.com/XTLS/Xray-core/releases/download/v26.12.22/Xray-windows-64.zip'
        Hash  = '911102b2e68f91e38c44a54081657c25c586a1f4119a809b68e24c2e382a369d'
        Files = @('xray.exe')
    }
    @{
        Name  = 'sing-box'
        Url   = 'https://github.com/SagerNet/sing-box/releases/download/v1.14.10/sing-box-1.14.10-windows-amd64.zip'
        Hash  = 'd7511909646e200c4e37ca518755d9c111d890eb41db7314e88c92c5f8005a77'
        Files = @('sing-box.exe', 'libcronet.dll') # the dll is loaded by the naive outbound
    }
)

# Iranian rule files, pinned by commit; licences in THIRD-PARTY-NOTICES.txt. GeoLite2 (CC BY-SA 4.0 plus MaxMind's terms) requires replacing old copies within 30 days of a new one, so take a new geoip-ir.srs for every release.
$rules = @(
    @{
        Name = 'geoip-ir.srs'
        Url  = 'https://raw.githubusercontent.com/SagerNet/sing-geoip/c948ee42f8a031c96bda72b172dc97a9906083d5/geoip-ir.srs'
        Hash = 'af643c7985f21f13fb2e2ea3876e915af3564fcad5ddd62688f1b55b50fb11b8'
    }
    @{
        Name = 'geosite-category-ir.srs'
        Url  = 'https://raw.githubusercontent.com/SagerNet/sing-geosite/2ee907bb110ca60e4fa6e0ab9e0644bf38db3447/geosite-category-ir.srs'
        Hash = '1466772407db3baad2ad3ecfcb9d020ff428c91cc4a57f27d1c207c4594dfb19'
    }
)

$out = Join-Path (Split-Path -Parent $PSScriptRoot) 'engines'
$tmp = Join-Path $out '.download'

try {
    if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Recurse -Force }
    New-Item -ItemType Directory -Force -Path $tmp | Out-Null

    foreach ($e in $engines) {
        $zip = Join-Path $tmp "$($e.Name).zip"
        Write-Host "Downloading $($e.Url)"
        Invoke-WebRequest -UseBasicParsing -Uri $e.Url -OutFile $zip
        $actual = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash
        if ($actual -ne $e.Hash) {
            throw "SHA-256 mismatch for $($e.Name): expected $($e.Hash), got $($actual.ToLower())"
        }
    }

    foreach ($r in $rules) {
        $file = Join-Path $tmp $r.Name
        Write-Host "Downloading $($r.Url)"
        Invoke-WebRequest -UseBasicParsing -Uri $r.Url -OutFile $file
        $actual = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash
        if ($actual -ne $r.Hash) {
            throw "SHA-256 mismatch for $($r.Name): expected $($r.Hash), got $($actual.ToLower())"
        }
    }
    New-Item -ItemType Directory -Force -Path (Join-Path $out 'rules') | Out-Null
    foreach ($r in $rules) {
        Copy-Item -LiteralPath (Join-Path $tmp $r.Name) -Destination (Join-Path $out "rules\$($r.Name)") -Force
    }

    foreach ($e in $engines) {
        $dir = Join-Path $tmp $e.Name
        Expand-Archive -LiteralPath (Join-Path $tmp "$($e.Name).zip") -DestinationPath $dir
        foreach ($name in $e.Files + 'LICENSE') {
            $found = Get-ChildItem -LiteralPath $dir -Recurse -File -Filter $name | Select-Object -First 1
            if (-not $found) { throw "$name is missing from the $($e.Name) zip" }
            $target = if ($name -eq 'LICENSE') { "LICENSE-$($e.Name).txt" } else { $name }
            Copy-Item -LiteralPath $found.FullName -Destination (Join-Path $out $target) -Force
        }
    }
    Write-Host "Engines are in $out"
}
catch {
    Write-Host "ERROR: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}
finally {
    if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Recurse -Force }
}
