$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
$wsl = Get-Command wsl.exe -ErrorAction SilentlyContinue
if (-not $wsl) {
    throw 'Rust sidecar releases are Linux x86_64 only. Run scripts/build-rust-core-release.sh on Ubuntu/WSL2 or use the GitHub Release workflow.'
}

$wslPath = (& $wsl.Source wslpath -a $repoRoot).Trim()
if ($LASTEXITCODE -ne 0 -or -not $wslPath) {
    throw 'Could not resolve the repository path inside WSL2.'
}
$quotedPath = "'" + $wslPath.Replace("'", "'\''") + "'"
$command = "cd $quotedPath && bash scripts/build-rust-core-release.sh"
& $wsl.Source bash -lc $command
if ($LASTEXITCODE -ne 0) {
    throw "Rust Linux x86_64 release build failed with exit code $LASTEXITCODE."
}
