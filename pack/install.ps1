<#
    install.ps1 — set up reverse-tools on a Windows machine.

    Works from either:
      - A cloned Git repo:        .\pack\install.ps1 -Root "D:\reverse-tools" -BinariesZip .\reverse-tools-binaries.zip
      - An extracted Drive pack:  .\install.ps1 -Root "D:\reverse-tools"

    Steps:
      1. extract -BinariesZip (if given) and copy tools/scripts/signatures to -Root
      2. create a Python 3.12 venv and install pinned deps (uv)
      3. install pyghidra from Ghidra's bundled wheels
      4. install rea-agents (npm) and print MCP registration snippet
      5. install binwalk inside WSL Ubuntu (optional, -SkipBinwalk)
      6. install the skill into -SkillDir with real paths substituted
      7. run scripts\rt_selftest.py
#>
[CmdletBinding()]
param(
    [string]$Root = "D:\reverse-tools",
    [string]$SkillDir = "$env:USERPROFILE\.agents\skills\reverse-tools",
    [switch]$AgentsSkill,
    [string]$BinariesZip = "",
    [string]$ReaVersion = "7.0.0",
    [string]$WslDistro = "Ubuntu",
    [switch]$SkipBinwalk,
    [switch]$SkipRea,
    [switch]$SkipSkill,
    [switch]$Force
)

if ($AgentsSkill) {
    $SkillDir = "$env:USERPROFILE\.agents\skills\reverse-tools"
}

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
if ((Split-Path -Leaf $ScriptDir) -eq "pack" -and (Test-Path (Join-Path (Split-Path -Parent $ScriptDir) "scripts\rt_selftest.py"))) {
    $SourceRoot = Split-Path -Parent $ScriptDir
} else {
    $SourceRoot = $ScriptDir
}
$script:fail = @()

function Step($n, $msg) { Write-Host "`n[$n] $msg" -ForegroundColor Cyan }
function Ok($msg)       { Write-Host "    OK   $msg" -ForegroundColor Green }
function Warn($msg)     { Write-Host "    WARN $msg" -ForegroundColor Yellow }
function Fail($msg)     { Write-Host "    FAIL $msg" -ForegroundColor Red; $script:fail += $msg }

function Have($exe) { return [bool](Get-Command $exe -ErrorAction SilentlyContinue) }

function Copy-Tree([string]$Source, [string]$Destination, [switch]$ExpandTokens) {
    $sourceFull = [IO.Path]::GetFullPath($Source).TrimEnd('\')
    $destinationFull = [IO.Path]::GetFullPath($Destination).TrimEnd('\')
    if ($sourceFull -eq $destinationFull) { throw "Source and destination must differ" }
    New-Item -ItemType Directory -Force -Path $destinationFull | Out-Null
    foreach ($item in Get-ChildItem -LiteralPath $sourceFull -Recurse -File -Force) {
        $relative = $item.FullName.Substring($sourceFull.Length).TrimStart('\')
        $target = Join-Path $destinationFull $relative
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $target) | Out-Null
        if ($ExpandTokens -and $item.Extension -in @('.md','.yaml','.yml','.json','.txt')) {
            $text = [IO.File]::ReadAllText($item.FullName)
            $text = $text.Replace('{{RT}}', ($Root -replace '\\','/'))
            $text = $text.Replace('{{USERPROFILE}}', ($env:USERPROFILE -replace '\\','/'))
            [IO.File]::WriteAllText($target, $text, (New-Object Text.UTF8Encoding($false)))
        } else { Copy-Item -LiteralPath $item.FullName -Destination $target -Force }
    }
}

Step 1 "Staging tools into $Root"
if ((Test-Path $Root) -and -not $Force) {
    $existing = Get-ChildItem $Root -ErrorAction SilentlyContinue
    if ($existing) { Warn "$Root is not empty; merging (use -Force to overwrite files)" }
}
New-Item -ItemType Directory -Force -Path $Root | Out-Null

if ($BinariesZip) {
    if (-not (Test-Path -LiteralPath $BinariesZip)) {
        Fail "BinariesZip not found: $BinariesZip"
    } else {
        $stage = Join-Path ([IO.Path]::GetTempPath()) ("rt-bin-" + [Guid]::NewGuid().ToString("N").Substring(0, 8))
        try {
            Write-Host "    Extracting $BinariesZip ..."
            Expand-Archive -LiteralPath $BinariesZip -DestinationPath $stage -Force
            $topDirs = Get-ChildItem -LiteralPath $stage -Directory
            $binBase = if ($topDirs.Count -eq 1 -and ($topDirs[0].Name -in @("reverse-tools-binaries", "reverse-tools-drive"))) {
                $topDirs[0].FullName
            } else {
                $stage
            }
            foreach ($d in @("ghidra","rizin","x64dbg","die","jadx","de4dot","asar","unpackers")) {
                $src = Join-Path $binBase $d
                if (Test-Path $src) {
                    Copy-Tree $src (Join-Path $Root $d)
                    Ok "extracted $d"
                }
            }
        } finally {
            if (Test-Path $stage) { Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue }
        }
    }
}

$rootFull = [IO.Path]::GetFullPath($Root).TrimEnd('\')
$srcFull  = [IO.Path]::GetFullPath($SourceRoot).TrimEnd('\')
if ($rootFull -ne $srcFull) {
    foreach ($d in @("ghidra","rizin","x64dbg","die","jadx","de4dot","asar","VMP-Research","signatures","scripts","unpackers")) {
        $src = Join-Path $SourceRoot $d
        if (Test-Path $src) {
            Copy-Tree $src (Join-Path $Root $d)
            Ok "copied $d"
        } elseif (-not (Test-Path (Join-Path $Root $d))) {
            Warn "missing in source and destination: $d"
        }
    }
} else {
    Ok "running directly inside toolkit root $Root; skipping self-copy"
}

Step 2 "Python venv + pinned dependencies"
$reqFile = if (Test-Path (Join-Path $SourceRoot "requirements.txt")) {
    Join-Path $SourceRoot "requirements.txt"
} else {
    Join-Path $SourceRoot "pack\requirements.txt"
}
if (-not (Have "uv")) {
    Fail "uv not found. Install it first:  winget install astral-sh.uv   (or: powershell -c `"irm https://astral.sh/uv/install.ps1 | iex`")"
} elseif (-not (Test-Path $reqFile)) {
    Fail "requirements.txt not found at $reqFile"
} else {
    $venv = Join-Path $Root "venv-re"
    if ((Test-Path $venv) -and $Force) {
        $venvFull = (Resolve-Path -LiteralPath $venv).Path
        if ($venvFull -ne (Join-Path $rootFull 'venv-re')) { throw 'Refusing to remove venv outside toolkit root' }
        Remove-Item -LiteralPath $venvFull -Recurse -Force
    }
    if (-not (Test-Path $venv)) { uv venv $venv --python 3.12 | Out-Null; Ok "venv created: $venv" }
    $py = Join-Path $venv "Scripts\python.exe"
    if (Test-Path $py) {
        uv pip install -r $reqFile --python $py
        if ($LASTEXITCODE -eq 0) { Ok "requirements installed" } else { Fail "requirements install failed" }
    } else { Fail "venv python missing at $py" }
}

Step 3 "pyghidra from Ghidra's own wheels (version-matched)"
$dist = Join-Path $Root "ghidra\Ghidra\Features\PyGhidra\pypkg\dist"
$py = Join-Path $Root "venv-re\Scripts\python.exe"
if ((Test-Path $dist) -and (Test-Path $py)) {
    $pg = Get-ChildItem $dist -Filter "pyghidra-*.whl" | Select-Object -First 1
    $jp = Get-ChildItem $dist -Filter "jpype1-*-cp312-*-win_amd64.whl" | Select-Object -First 1
    if ($pg -and $jp) {
        uv pip install $pg.FullName $jp.FullName --python $py
        if ($LASTEXITCODE -eq 0) { Ok "pyghidra + jpype1 installed" } else { Fail "pyghidra install failed" }
    } else { Warn "pyghidra/jpype wheels not found in $dist" }
} else { Warn "Ghidra dist dir or venv missing; skipped" }

Step 4 "REA MCP (npm global)"
if ($SkipRea) { Warn "skipped (-SkipRea)" }
elseif (-not (Have "node")) { Fail "node not found; REA needs Node ^22.23.4 || ^24.22.1 || >=26.12.1" }
else {
    $nv = (& node -v).TrimStart("v")
    $ok = $false
    try {
        $v = [version]$nv
        if (($v.Major -eq 22 -and $v -ge [version]"22.23.4") -or
            ($v.Major -eq 24 -and $v -ge [version]"24.22.1") -or
            ($v.Major -eq 26 -and $v -ge [version]"26.12.1") -or ($v.Major -gt 26)) { $ok = $true }
    } catch { }
    if (-not $ok) {
        Fail "node $nv is too old for rea-agents. Install Node 24.22.1+ or 26.12.1+, then re-run."
    } else {
        npm i -g "rea-agents@$ReaVersion" | Out-Null
        if ($LASTEXITCODE -eq 0) {
            Ok "rea-agents $ReaVersion installed"
            $entry = Join-Path (npm root -g) "rea-agents\scripts\rea.mjs"
            if (Test-Path $entry) {
                Write-Host @"

    Add this to your agent/Hermes MCP configuration:

      rea:
        command: $((Get-Command node).Source -replace '\\','/')
        args:
          - $($entry -replace '\\','/')
          - mcp
        env:
          GHIDRA_INSTALL_DIR: $($Root -replace '\\','/')/ghidra
        enabled: true

    Without GHIDRA_INSTALL_DIR the Ghidra provider stays unavailable.

"@ -ForegroundColor DarkGray
            }
        } else { Fail "npm install failed" }
    }
}

Step 5 "binwalk inside WSL"
if ($SkipBinwalk) { Warn "skipped (-SkipBinwalk)" }
else {
    $wsl = & wsl -d $WslDistro -u root -e bash -lc "command -v binwalk || (apt-get update -qq && apt-get install -y -qq binwalk && command -v binwalk)" 2>&1
    if ($wsl -match "/binwalk") { Ok "binwalk present in WSL $WslDistro" }
    else { Warn "could not install binwalk in WSL $WslDistro (offline? no distro?). binwalk_win.py will fail until fixed." }
}

Step 6 "Installing the reverse-tools skill"
if ($SkipSkill) { Warn "skipped (-SkipSkill)" }
else {
    $src = Join-Path $SourceRoot "skill"
    if (Test-Path (Join-Path $src "SKILL.md")) {
        New-Item -ItemType Directory -Force -Path $SkillDir | Out-Null
        Copy-Tree $src $SkillDir -ExpandTokens
        Ok "skill written to $SkillDir"
    } else { Fail "source has no skill/SKILL.md" }
}

Step 7 "Self-test"
$st = Join-Path $Root "scripts\rt_selftest.py"
if ((Test-Path $st) -and (Test-Path $py)) {
    & $py $st -Root $Root
    if ($LASTEXITCODE -ne 0) { Fail "rt_selftest.py failed with exit $LASTEXITCODE" }
} else { Fail "rt_selftest.py or Python missing" }

Write-Host ""
if ($script:fail.Count -eq 0) { Write-Host "INSTALL COMPLETE" -ForegroundColor Green }
else {
    Write-Host "FINISHED WITH ERRORS:" -ForegroundColor Red
    $script:fail | ForEach-Object { Write-Host "  - $_" -ForegroundColor Red }
    exit 1
}
