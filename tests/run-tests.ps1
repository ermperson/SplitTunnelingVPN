# Сборка и запуск изолированных проверок SplitTunnelingVPN.
# Ничего не меняет в реальных списках/маршрутах: тестовые exe запускаются из
# отдельных временных папок, а DataProbe/UiProbe работают только в %TEMP%.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path $csc)) { throw "Не найден csc.exe: $csc" }

$source = Join-Path $root 'src\SplitTunnelingVPN.cs'
$tests = @('NetProbe', 'DataProbe', 'RouteProbe', 'TrackerProbe', 'UiProbe', 'ApiProbe')
$failed = 0

foreach ($name in $tests) {
    $dir = Join-Path $env:TEMP ('stvpn-test-' + $name + '-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $dir | Out-Null
    $exe = Join-Path $dir ($name + '.exe')
    $test = Join-Path $PSScriptRoot ($name + '.cs')
    $main = 'SplitTunnelingVPN.Tests.' + $name
    Write-Host ("=== " + $name + " ===")
    & $csc /nologo /target:exe "/main:$main" "/out:$exe" `
        /r:System.dll /r:System.Core.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll `
        $source $test
    if ($LASTEXITCODE -ne 0) {
        Write-Host "BUILD FAILED: $name"
        $failed++
        Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue
        continue
    }
    & $exe
    $code = $LASTEXITCODE
    if ($code -ne 0) {
        Write-Host "TEST FAILED: $name (exit $code)"
        $failed++
    }
    Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue
}

if ($failed -ne 0) {
    Write-Host ("FAILED: " + $failed)
    exit 1
}
Write-Host 'ALL TESTS PASSED'
exit 0
