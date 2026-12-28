param(
    [switch]$Console,
    [string]$Version = '',
    [string]$OutDir = 'dist'
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Push-Location -LiteralPath $root
try {
    if (-not $Version) {
        try {
            $Version = (& git describe --tags --always --dirty 2>$null).Trim()
        } catch {
            $Version = ''
        }
        if (-not $Version) { $Version = 'dev' }
    }
    New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
    $ldflags = "-s -w -X main.version=$Version"
    if (-not $Console) {
        $ldflags = "-H=windowsgui $ldflags"
    }
    $env:GOOS = 'windows'
    $env:GOARCH = 'amd64'
    $env:CGO_ENABLED = '0'
    $output = Join-Path $OutDir 'tsgateway.exe'
    & go build -trimpath -ldflags $ldflags -o $output ./cmd/tsgateway
    if ($LASTEXITCODE -ne 0) {
        throw "go build failed with exit code $LASTEXITCODE"
    }
    Write-Host "Built $output ($Version)"
} finally {
    Pop-Location
}
