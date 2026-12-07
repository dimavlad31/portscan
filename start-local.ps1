param([string]$Model = 'qwen3:4b-instruct')
$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
$nodeCommand = Get-Command node -ErrorAction SilentlyContinue
$nodeExe = if ($nodeCommand) { $nodeCommand.Source } else { $null }
if (-not $nodeExe) {
    $runtimePackage = Get-AppxPackage -Name OpenAI.CodexPrimaryRuntime -ErrorAction SilentlyContinue | Sort-Object Version -Descending | Select-Object -First 1
    if ($runtimePackage) {
        $bundledNode = Join-Path $runtimePackage.InstallLocation 'dependencies\node\bin\node.exe'
        if (Test-Path -LiteralPath $bundledNode) { $nodeExe = $bundledNode }
    }
}
if (-not $nodeExe) { throw 'Instalează Node.js 22+ sau rulează acest script din terminalul Codex.' }
$ollamaCommand = Get-Command ollama -ErrorAction SilentlyContinue
$ollamaExe = if ($ollamaCommand) { $ollamaCommand.Source } else { Join-Path $env:LOCALAPPDATA 'Programs\Ollama\ollama.exe' }
if (-not (Test-Path -LiteralPath $ollamaExe)) { throw 'Ollama nu este instalat. Vezi README.md.' }
$env:AI_PROVIDER = 'ollama'
$env:OLLAMA_MODEL = $Model
$env:OLLAMA_NO_CLOUD = '1'
$env:OLLAMA_HOST = '127.0.0.1:11434'
try { $null = Invoke-RestMethod -Uri 'http://127.0.0.1:11434/api/tags' -TimeoutSec 3 }
catch {
    Start-Process -FilePath $ollamaExe -ArgumentList 'serve' -WindowStyle Hidden
    for ($attempt = 0; $attempt -lt 20; $attempt++) {
        try { $null = Invoke-RestMethod -Uri 'http://127.0.0.1:11434/api/tags' -TimeoutSec 2; break }
        catch { Start-Sleep -Milliseconds 500 }
    }
}
Write-Host "AI local: $Model. Scanarile se pornesc manual din pagina."
Write-Host 'Oprire backend: Ctrl+C. Ollama ramane disponibil local.'
& $nodeExe server.mjs
