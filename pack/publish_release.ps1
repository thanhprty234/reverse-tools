<#
    publish_release.ps1 — prepare and optionally upload the binary asset pack to a GitHub Release.

    Default is dry-run (verifies sync, selftest, regressions, builds binaries zip < 2 GB).
    Pass -Publish to run `gh release create`.
#>
[CmdletBinding()]
param(
    [string]$Tag = "v$(Get-Date -Format 'yyyy.MM.dd')",
    [string]$Repo = "",
    [switch]$Publish,
    [switch]$SkipZip
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$Py = Join-Path $RepoRoot "venv-re\Scripts\python.exe"
if (-not (Test-Path $Py)) { throw "Missing venv python: $Py" }

Write-Host "[1/4] Checking skill sync & leak scan..." -ForegroundColor Cyan
& $Py (Join-Path $RepoRoot "pack\sync_skill.py") --check
if ($LASTEXITCODE -ne 0) { throw "sync_skill.py --check failed" }

Write-Host "[2/4] Running rt_selftest.py --quick & test_regressions.py..." -ForegroundColor Cyan
& $Py (Join-Path $RepoRoot "scripts\rt_selftest.py") --quick
if ($LASTEXITCODE -ne 0) { throw "rt_selftest.py --quick failed" }

$scratch = Join-Path ([IO.Path]::GetTempPath()) ("rt-rel-" + [Guid]::NewGuid().ToString("N").Substring(0, 8))
$env:RT_TEST_SCRATCH = $scratch
try {
    & $Py -B (Join-Path $RepoRoot "scripts\test_regressions.py") -v
    if ($LASTEXITCODE -ne 0) { throw "test_regressions.py failed" }
} finally {
    if (Test-Path $scratch) { Remove-Item -LiteralPath $scratch -Recurse -Force -ErrorAction SilentlyContinue }
}

$stamp = Get-Date -Format "yyyy-MM-dd"
$zipPath = Join-Path $RepoRoot "dist\reverse-tools-binaries-$stamp.zip"
$shaPath = "$zipPath.sha256"

if (-not $SkipZip) {
    Write-Host "[3/4] Building binary release pack (--binaries-only)..." -ForegroundColor Cyan
    & $Py (Join-Path $RepoRoot "pack\make_bundle.py") --binaries-only --clean
    if ($LASTEXITCODE -ne 0) { throw "make_bundle.py --binaries-only failed" }
    $sizeGB = (Get-Item $zipPath).Length / 1GB
    Write-Host ("    Asset size: {0:N2} GB (GitHub limit: 2.00 GB)" -f $sizeGB) -ForegroundColor Green
    if ($sizeGB -ge 2.0) { throw "Binary zip exceeds GitHub Release 2 GB single-asset limit" }
} else {
    Write-Host "[3/4] Skipping zip build (-SkipZip)" -ForegroundColor Yellow
}

$ghArgs = @("release", "create", $Tag, $zipPath, $shaPath, "--title", "reverse-tools $Tag", "--notes", "Portable binary toolchain pack for reverse-tools (Cách 1).")
if ($Repo) { $ghArgs += @("--repo", $Repo) }

if ($Publish) {
    Write-Host "[4/4] Uploading release via gh..." -ForegroundColor Cyan
    & gh @ghArgs
    if ($LASTEXITCODE -ne 0) { throw "gh release create failed" }
    Write-Host "Release $Tag published." -ForegroundColor Green
} else {
    Write-Host "[4/4] Dry-run complete. Run this to publish:" -ForegroundColor Yellow
    Write-Host ("    gh " + ($ghArgs -join " "))
}
