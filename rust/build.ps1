# Build CallTrace.exe (needs Rust with the MSVC toolchain and Visual Studio Build Tools)
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
# static C runtime, and keep the builder's folder names out of the exe
$env:CARGO_ENCODED_RUSTFLAGS = @("-C", "target-feature=+crt-static",
    "--remap-path-prefix", "$env:USERPROFILE=~", "--remap-path-prefix", "$PSScriptRoot=.") -join [char]0x1f
cargo build --release
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
Copy-Item target\release\calltrace.exe CallTrace.exe -Force
Write-Host "Built $PSScriptRoot\CallTrace.exe"
