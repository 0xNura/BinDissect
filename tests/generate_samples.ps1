param(
    [string]$OutputDir = (Join-Path $PSScriptRoot "samples")
)

$ErrorActionPreference = "Stop"
$testProject = Join-Path $PSScriptRoot "BinDissect.Tests\BinDissect.Tests.csproj"

dotnet run --project $testProject -- --emit-samples $OutputDir

Write-Host ""
Write-Host "Samples ready. Test BinDissect CLI with:"
Write-Host "  dotnet run --project src/BinDissect.csproj -- `"$OutputDir\benign_sample.exe`" --no-intel"
Write-Host "  dotnet run --project src/BinDissect.csproj -- --dir `"$OutputDir`" --no-intel"
