# Cross-platform Windows installer for SENTINEL (PowerShell 5.1 / 7+).
#
# Installs SENTINEL into an isolated user virtual environment so system Python
# packages are never modified, adds SENTINEL to the Start menu, creates a
# `sentinel.cmd` shim in your user bin folder, and adds that folder to your User PATH (no administrator rights needed).
#
# Usage:
#   .\install.ps1                  # Install (local repo if present, else GitHub)
#   .\install.ps1 -Editable        # Editable install from local repo
#   .\install.ps1 -Dev             # Include dev/test dependencies
#   .\install.ps1 -NoPath          # Do not modify User PATH
#   .\install.ps1 -NoShortcut      # Do not add SENTINEL to the Start menu
#   .\install.ps1 -Uninstall       # Remove SENTINEL venv, shim, and shortcut (keeps user data)

[CmdletBinding()]
param(
    [switch]$Editable,
    [switch]$Dev,
    [switch]$NoPath,
    [switch]$NoShortcut,
    [switch]$Uninstall,
    [string]$InstallDir = $(Join-Path $env:LOCALAPPDATA "SENTINEL"),
    [string]$BinDir = $(Join-Path $env:LOCALAPPDATA "SENTINEL\bin"),
    [string]$ShortcutDir = [Environment]::GetFolderPath("Programs"),
    [string]$RepoUrl = "https://github.com/mabddev/sentinel.git",
    [string]$Python = ""
)

$ErrorActionPreference = "Stop"

$VenvDir = Join-Path $InstallDir "venv"
$Launcher = Join-Path $BinDir "sentinel.cmd"
$Shortcut = Join-Path $ShortcutDir "SENTINEL.lnk"

function Uninstall-Sentinel {
    Write-Host "Uninstalling SENTINEL..."
    if (Test-Path $Launcher) {
        Remove-Item -Force $Launcher
    }
    if (Test-Path $Shortcut) {
        Remove-Item -Force $Shortcut
    }
    if (Test-Path $VenvDir) {
        Remove-Item -Recurse -Force $VenvDir
    }
    Write-Host "Removed the Start menu entry, launcher ($Launcher), and virtual environment ($VenvDir)."
    Write-Host "Note: Your user data, logs, settings, and databases were left untouched."
}

if ($Uninstall) {
    Uninstall-Sentinel
    exit 0
}

function Test-PythonVersion {
    param([string]$Exe, [string[]]$PrefixArgs)
    try {
        & $Exe @PrefixArgs -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 9) else 1)" 2>$null | Out-Null
        return ($LASTEXITCODE -eq 0)
    } catch {
        return $false
    }
}

function Find-Python {
    if ($Python) {
        if (Test-PythonVersion -Exe $Python -PrefixArgs @()) {
            return @{ Exe = $Python; Args = @() }
        }
        throw "Specified Python '$Python' is not a valid Python 3.9+ executable."
    }

    if ((Get-Command py -ErrorAction SilentlyContinue) -and (Test-PythonVersion -Exe "py" -PrefixArgs @("-3"))) {
        return @{ Exe = "py"; Args = @("-3") }
    }
    if ((Get-Command python -ErrorAction SilentlyContinue) -and (Test-PythonVersion -Exe "python" -PrefixArgs @())) {
        return @{ Exe = "python"; Args = @() }
    }
    if ((Get-Command python3 -ErrorAction SilentlyContinue) -and (Test-PythonVersion -Exe "python3" -PrefixArgs @())) {
        return @{ Exe = "python3"; Args = @() }
    }
    throw "Python 3.9 or newer was not found. Install it from https://www.python.org/downloads/ (enable 'Add Python to PATH')."
}

$ScriptDir = $PSScriptRoot
$LocalSource = ""
if ($ScriptDir -and (Test-Path (Join-Path $ScriptDir "pyproject.toml")) -and (Test-Path (Join-Path $ScriptDir "src\sentinel"))) {
    $LocalSource = $ScriptDir
} elseif ((Test-Path ".\pyproject.toml") -and (Test-Path ".\src\sentinel")) {
    $LocalSource = (Get-Location).Path
}

if ($Editable -and -not $LocalSource) {
    throw "-Editable requires running install.ps1 from a local SENTINEL checkout."
}

$PyInfo = Find-Python
$PyVersion = (& $PyInfo.Exe @($PyInfo.Args) -c "import platform; print(platform.python_version())").Trim()

Write-Host "Using Python: $($PyInfo.Exe) ($PyVersion)"
Write-Host "Isolated venv: $VenvDir"
Write-Host "Launcher path: $Launcher"

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
New-Item -ItemType Directory -Force -Path $BinDir | Out-Null

$VenvPython = Join-Path $VenvDir "Scripts\python.exe"
if (-not (Test-Path $VenvPython)) {
    Write-Host "Creating isolated virtual environment..."
    & $PyInfo.Exe @($PyInfo.Args) -m venv $VenvDir
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to create virtual environment at $VenvDir."
    }
}

if ($LocalSource) {
    $Target = if ($Dev) { "$LocalSource[dev]" } else { $LocalSource }
} else {
    if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
        throw "git is required to install from $RepoUrl (or clone the repo and run .\install.ps1)."
    }
    $Target = if ($Dev) { "sentinel[dev] @ git+$RepoUrl" } else { "git+$RepoUrl" }
}

Write-Host "Installing SENTINEL into isolated environment..."
& $VenvPython -m pip install --upgrade pip | Out-Null
if ($Editable) {
    & $VenvPython -m pip install -e $Target
} else {
    & $VenvPython -m pip install --upgrade $Target
}
if ($LASTEXITCODE -ne 0) {
    throw "Failed to install SENTINEL."
}

# The fast log reader is a ready-made file of the same release. Without it, logs are read with Python, which is slower.
$ErrorActionPreference = "Continue"
$Version = & $VenvPython -c "import sentinel; print(sentinel.__version__)"
& $VenvPython -m pip install --quiet --disable-pip-version-check --upgrade --no-index --find-links "https://github.com/mabddev/sentinel/releases/expanded_assets/v$Version" "sentinel-reader==$Version" 2>$null | Out-Null
if ($LASTEXITCODE -eq 0) { Write-Host "Added the fast log reader." } else { Write-Host "No fast log reader for this version or system. SENTINEL reads logs with Python instead." }
$ErrorActionPreference = "Stop"

# Create a .cmd shim (handles spaces in paths cleanly).
$ShimContent = "@echo off`r`n`"$VenvPython`" -m sentinel %*`r`n"
Set-Content -Path $Launcher -Value $ShimContent -Encoding ASCII

$InstalledVer = (& $Launcher --version 2>&1) -join " "
Write-Host "Verified command: $InstalledVer"

if (-not $NoShortcut) {
    $IconPath = & $VenvPython -c "import os, sentinel; print(os.path.join(os.path.dirname(sentinel.__file__), 'gui', 'assets', 'sentinel.ico'))"
    New-Item -ItemType Directory -Force -Path $ShortcutDir | Out-Null
    $Link = (New-Object -ComObject WScript.Shell).CreateShortcut($Shortcut)
    $Link.TargetPath = Join-Path $VenvDir "Scripts\sentinel-gui.exe"
    $Link.WorkingDirectory = $env:USERPROFILE
    $Link.IconLocation = "$IconPath,0"
    $Link.Description = "Security log, network, and evidence analysis"
    $Link.Save()
    Write-Host "Added SENTINEL to the Start menu."
}

if (-not $NoPath) {
    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $PathEntries = @()
    if ($UserPath) {
        $PathEntries = $UserPath -split ";" | Where-Object { $_ -ne "" }
    }
    $NormalizedBin = $BinDir.TrimEnd("\")
    $AlreadyPresent = $false
    foreach ($Entry in $PathEntries) {
        if ($Entry.TrimEnd("\").Equals($NormalizedBin, [StringComparison]::OrdinalIgnoreCase)) {
            $AlreadyPresent = $true
            break
        }
    }
    if (-not $AlreadyPresent) {
        $NewPath = if ($UserPath) { "$UserPath;$BinDir" } else { $BinDir }
        [Environment]::SetEnvironmentVariable("Path", $NewPath, "User")
        Write-Host "Added $BinDir to your User PATH."
        Write-Host ""
        Write-Host "Success! Open a new terminal and run 'sentinel' (no venv activation needed)."
    } else {
        Write-Host ""
        Write-Host "Success! Run 'sentinel' from any terminal (no venv activation needed)."
    }
} else {
    Write-Host ""
    Write-Host "Success! Add $BinDir to your User PATH to run 'sentinel' from anywhere."
}
