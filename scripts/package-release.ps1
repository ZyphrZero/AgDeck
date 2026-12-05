<#
.SYNOPSIS
    Assemble the single-entry AgDeck Windows distribution directory.
.DESCRIPTION
    Builds release binaries (unless -SkipBuild is passed) and stages a clean
    single-entry layout where users only ever launch `agdeck.exe`, while
    internal helpers live under `bin\`:

        dist\AgDeck\
        ├── agdeck.exe
        └── bin\
            ├── agdeck-tray.exe
            └── ag-patcher.exe
#>
[CmdletBinding()]
param(
    [switch]$SkipBuild,
    [string]$OutDir
)

$ErrorActionPreference = 'Stop'
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
if (-not $OutDir) {
    $OutDir = Join-Path $RepoRoot 'dist\AgDeck'
}

if (-not $SkipBuild) {
    Write-Host '[1/3] Building release workspace...' -ForegroundColor Cyan
    & cargo build --manifest-path (Join-Path $RepoRoot 'Cargo.toml') --release --workspace
    if ($LASTEXITCODE -ne 0) {
        throw "cargo build --release --workspace failed with exit code $LASTEXITCODE"
    }
}

$ReleaseDir = Join-Path $RepoRoot 'target\release'
$SrcCli = Join-Path $ReleaseDir 'agdeck.exe'
$SrcTray = Join-Path $ReleaseDir 'agdeck-tray.exe'
$SrcPatcher = Join-Path $ReleaseDir 'ag-patcher.exe'

foreach ($required in @($SrcCli, $SrcTray)) {
    if (-not (Test-Path -LiteralPath $required)) {
        throw "Missing release binary: $required (run without -SkipBuild first)"
    }
}

$BinDir = Join-Path $OutDir 'bin'
$DstCli = Join-Path $OutDir 'agdeck.exe'
$DstTray = Join-Path $BinDir 'agdeck-tray.exe'

# If a tray helper inside the destination folder is currently running, ask it to exit gracefully
# via WM_CLOSE before overwriting its binary.
if (Test-Path -LiteralPath $DstTray) {
    $normDstTray = (Resolve-Path -LiteralPath $DstTray).Path
    $runningFromDst = Get-Process -Name 'agdeck-tray' -ErrorAction SilentlyContinue | Where-Object {
        try {
            $_.Path -and ([string]::Equals($_.Path, $normDstTray, [System.StringComparison]::OrdinalIgnoreCase))
        } catch {
            $false
        }
    }
    if ($runningFromDst) {
        Write-Host '[2/3] Gracefully stopping running tray helper in target dist folder...' -ForegroundColor Yellow
        & $SrcCli tray stop | Out-Null
        Start-Sleep -Milliseconds 300
    }
}

Write-Host "[2/3] Staging single-entry layout into $OutDir ..." -ForegroundColor Cyan
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
New-Item -ItemType Directory -Path $BinDir -Force | Out-Null

# Clean up any previous `.old` binaries left behind by an in-use rename.
foreach ($dir in @($OutDir, $BinDir)) {
    Get-ChildItem -LiteralPath $dir -Filter '*.old' -ErrorAction SilentlyContinue | ForEach-Object {
        Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue
    }
}

# Remove any legacy flat sibling binaries left over at top level of OutDir.
foreach ($legacy in @('agdeck-tray.exe', 'ag-patcher.exe')) {
    $legacyPath = Join-Path $OutDir $legacy
    if (Test-Path -LiteralPath $legacyPath) {
        Remove-Item -LiteralPath $legacyPath -Force
    }
}

function Copy-BinarySafe {
    param([string]$Src, [string]$Dst, [string]$Label)
    try {
        Copy-Item -LiteralPath $Src -Destination $Dst -Force -ErrorAction Stop
    } catch {
        # Windows forbids overwriting a running .exe in place, but allows an atomic same-volume rename.
        $oldBackup = "$Dst.$(Get-Date -Format 'yyyyMMddHHmmss').old"
        Move-Item -LiteralPath $Dst -Destination $oldBackup -Force
        Copy-Item -LiteralPath $Src -Destination $Dst -Force
        Write-Host "  (Renamed running $Label binary to $(Split-Path -Leaf $oldBackup); reopen agdeck.exe to use the new build)" -ForegroundColor Yellow
    }
}

Copy-BinarySafe -Src $SrcCli -Dst $DstCli -Label 'CLI'
Copy-BinarySafe -Src $SrcTray -Dst $DstTray -Label 'tray'
if (Test-Path -LiteralPath $SrcPatcher) {
    Copy-BinarySafe -Src $SrcPatcher -Dst (Join-Path $BinDir 'ag-patcher.exe') -Label 'patcher'
}

Write-Host '[3/3] Done! Single-entry package ready:' -ForegroundColor Green
Write-Host "  Entry  : $DstCli"
Write-Host "  Helper : $DstTray"
if (Test-Path -LiteralPath (Join-Path $BinDir 'ag-patcher.exe')) {
    Write-Host "  Patcher: $(Join-Path $BinDir 'ag-patcher.exe')"
}
exit 0
