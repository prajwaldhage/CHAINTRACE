param([switch]$Rebuild)
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
if (!(Test-Path .venv/Scripts/python.exe)) {
    uv venv --python 3.12
    if ($LASTEXITCODE) { throw 'Virtual environment setup failed' }
}
if (!(Test-Path .venv/Lib/site-packages/nodejs_wheel/node.exe) -or !(Test-Path .venv/Lib/site-packages/cvss) -or !(Test-Path .venv/Lib/site-packages/google/genai) -or $Rebuild) {
    uv pip install --link-mode copy -r requirements-dev.txt
    if ($LASTEXITCODE) { throw 'Dependency installation failed' }
}
$env:PATH = "$PSScriptRoot\.venv\Lib\site-packages\nodejs_wheel;$env:PATH"
$env:NEXT_TELEMETRY_DISABLED = '1'
if ($Rebuild -or !(Test-Path frontend/out/index.html)) {
    Push-Location frontend
    try {
        ../.venv/Scripts/npm.exe ci --no-audit --no-fund
        if ($LASTEXITCODE) {throw 'npm ci failed'}
        node node_modules/next/dist/bin/next build --webpack
        if ($LASTEXITCODE) {throw 'Next.js build failed'}
    } finally {Pop-Location}
}
.venv/Scripts/python.exe -m backend
