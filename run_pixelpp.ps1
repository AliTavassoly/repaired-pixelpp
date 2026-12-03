param(
    [ValidateSet('demo', 'test', 'benchmark')][string]$Mode = 'test',
    [int]$Samples = 20
)
$ErrorActionPreference = 'Stop'
$taskPython = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $taskPython)) { throw 'Create the local .venv and install bitarray first.' }
$previousPath = $env:PYTHONPATH
try {
    $env:PYTHONPATH = Join-Path $PSScriptRoot 'vendor\bls_sigs_ref-master\python-impl'
    Push-Location $PSScriptRoot
    switch ($Mode) {
        'demo' { & $taskPython -B -u 'pixel++.py' }
        'test' { & $taskPython -B -u 'test_pixelpp.py' }
        'benchmark' { & $taskPython -B -u 'benchmark_pixelpp.py' --samples $Samples }
    }
    if ($LASTEXITCODE -ne 0) { throw "Pixel++ $Mode exited with code $LASTEXITCODE" }
} finally {
    Pop-Location
    $env:PYTHONPATH = $previousPath
}
