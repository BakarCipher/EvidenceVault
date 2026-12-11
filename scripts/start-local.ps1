$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path $PSScriptRoot -Parent
Set-Location -LiteralPath $projectRoot
if (Test-Path -LiteralPath (Join-Path $projectRoot '.deps')) {
    $env:PYTHONPATH = (Join-Path $projectRoot '.deps') + ';' + (Join-Path $projectRoot 'backend')
    $pythonExe = 'python'
} else {
    $pythonExe = Join-Path $projectRoot '.venv/Scripts/python.exe'
    if (-not (Test-Path -LiteralPath $pythonExe)) { throw 'Install dependencies first; see README.md.' }
    $env:PYTHONPATH = Join-Path $projectRoot 'backend'
}
& $pythonExe -m app.setup_keys
if ($LASTEXITCODE -ne 0) { throw 'Key setup failed.' }
$backendProcess = Start-Process -FilePath $pythonExe -ArgumentList '-m','uvicorn','app.main:app','--host','127.0.0.1','--port','8011' -WorkingDirectory $projectRoot -WindowStyle Hidden -PassThru
try {
    Set-Location -LiteralPath (Join-Path $projectRoot 'frontend')
    npm run dev
} finally {
    Stop-Process -Id $backendProcess.Id -ErrorAction SilentlyContinue
}
