$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$cargoBin = Join-Path $env:USERPROFILE '.cargo\bin'
if (($env:PATH -split ';') -notcontains $cargoBin) { $env:PATH = "$cargoBin;$env:PATH" }

$banned = @('tauri', 'wry', 'tao', 'webview2-com', 'arkguard-winnet', 'reqwest', 'hyper', 'h2', 'ureq', 'curl', 'curl-sys',
    'isahc', 'attohttpc', 'surf', 'native-tls', 'openssl', 'openssl-sys', 'rustls', 'tokio', 'async-std')

$passed = New-Object System.Collections.Generic.List[string]

function Invoke-Step([string]$Name, [scriptblock]$Body) {
    Write-Host "== $Name" -ForegroundColor Cyan
    $global:LASTEXITCODE = 0
    & $Body
    if ($LASTEXITCODE -ne 0) {
        Write-Host "FAILED: $Name (exit $LASTEXITCODE)" -ForegroundColor Red
        exit 1
    }
    $passed.Add($Name)
}

Push-Location -LiteralPath $root
try {
    Invoke-Step 'fmt' { cargo fmt --all -- --check }
    Invoke-Step 'clippy -D warnings' { cargo clippy --locked --workspace --all-targets -- -D warnings }
    $timed = @(
        'agent_fs::tests::agp_13_a_command_naming_more_paths_than_the_lookup_budget_asks',
        'agent_fs::tests::agp_13_long_and_deeply_nested_settings_finish_quickly_on_a_small_stack'
    )
    Invoke-Step 'test' { cargo test --locked --workspace -- @($timed | ForEach-Object { '--skip'; $_ }) }
    Invoke-Step 'tests with a time limit, one at a time' {
        foreach ($name in $timed) {
            $met = $false
            foreach ($try in 1..3) {
                $shown = @(cargo test --locked -p arkguard-core --lib -- --exact --test-threads=1 $name)
                $met = $LASTEXITCODE -eq 0 -and @($shown | Where-Object { $_ -match '^test result: ok\. 1 passed; 0 failed; 0 ignored' }).Count -eq 1
                Write-Host "$name — try $try of 3: $(if ($met) { 'within its limit' } else { 'over its limit' })"
                if ($met) { break }
            }
            if (-not $met) {
                $global:LASTEXITCODE = 1
                return
            }
        }
        $global:LASTEXITCODE = 0
    }
    Invoke-Step 'core without the disk layer: no disk, process, thread, clock or environment (ARC-5)' {
        cargo clippy --locked -p arkguard-core --no-default-features --lib -- -D warnings
        if ($LASTEXITCODE -ne 0) { return }
        cargo test --locked -p arkguard-core --no-default-features
    }
    Invoke-Step 'the program and its tests compile for Linux and macOS (PLAT-2)' {
        foreach ($target in 'x86_64-unknown-linux-gnu', 'aarch64-apple-darwin') {
            cargo clippy --locked -p arkguard-core -p arkguard-cli -p arkguard-winsec --all-targets --target $target -- -D warnings
            if ($LASTEXITCODE -ne 0) { return }
        }
    }
    Invoke-Step 'WebAssembly engine + extension tests in Node (ARC-6)' {
        cargo clippy --locked -p arkguard-wasm --target wasm32-unknown-unknown --release -- -D warnings
        if ($LASTEXITCODE -ne 0) { return }
        cargo build --locked -p arkguard-wasm --target wasm32-unknown-unknown --release
        if ($LASTEXITCODE -ne 0) { return }
        if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
            Write-Host 'node was not found: install Node.js 22 or newer (this step is never skipped)' -ForegroundColor Red
            $global:LASTEXITCODE = 1
            return
        }
        $tests = @(Get-ChildItem -LiteralPath (Join-Path $root 'extensions') -Recurse -File |
            Where-Object { $_.Name -match '\.test\.(mjs|cjs|js)$' -and $_.FullName -notmatch '[\\/]node_modules[\\/]' } |
            ForEach-Object { $_.FullName })
        if ($tests.Count -eq 0) {
            Write-Host 'no extension tests were found under extensions\' -ForegroundColor Red
            $global:LASTEXITCODE = 1
            return
        }
        $meta = cargo metadata --locked --format-version 1 --no-deps | ConvertFrom-Json
        if ($LASTEXITCODE -ne 0) { return }
        $env:ARKGUARD_WASM = Join-Path $meta.target_directory 'wasm32-unknown-unknown\release\arkguard_wasm.wasm'
        if (-not (Test-Path -LiteralPath $env:ARKGUARD_WASM)) {
            Write-Host "the engine file was not built: $env:ARKGUARD_WASM" -ForegroundColor Red
            $global:LASTEXITCODE = 1
            return
        }
        node --test @tests
    }
    Invoke-Step 'core/cli have no GUI/network crates (ARC-1, ARC-3)' {
        foreach ($pkg in 'arkguard-core', 'arkguard-cli', 'arkguard-wasm') {
            $target = if ($pkg -eq 'arkguard-wasm') { @('--target', 'wasm32-unknown-unknown') } else { @() }
            $names = cargo tree -p $pkg @target -e normal,build --prefix none --format '{p}' |
                ForEach-Object { ($_ -split ' ')[0] } | Sort-Object -Unique
            if ($LASTEXITCODE -ne 0) { return }
            $hit = @($names | Where-Object { ($banned -contains $_) -or ($_ -like 'tauri-*') })
            if ($hit.Count -gt 0) {
                Write-Host "$pkg has banned crates: $($hit -join ', ')" -ForegroundColor Red
                $global:LASTEXITCODE = 1
                return
            }
        }
    }
    Invoke-Step 'cargo deny (license / ban / source / advisory)' { cargo deny check }
    Invoke-Step 'cargo audit (RustSec) — a warning counts as a failure' {
        $ErrorActionPreference = 'Continue'
        cargo audit --deny warnings
    }
}
finally { Pop-Location }

Write-Host "All steps passed ($($passed.Count)): $($passed -join ' · ')" -ForegroundColor Green
