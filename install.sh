#!/usr/bin/env sh
# Cross-platform installer for SENTINEL (Linux, macOS, WSL, BSD).
#
# Installs SENTINEL into an isolated user virtual environment so system Python
# packages are never modified (PEP 668 safe, no sudo required), and places a
# `sentinel` launcher in ~/.local/bin so you can run `sentinel` from anywhere
# without activating a virtual environment.
#
# Usage:
#   ./install.sh                  # Install (local repo if present, else GitHub)
#   ./install.sh --editable       # Editable install from local repo
#   ./install.sh --dev            # Include dev/test dependencies (pytest, pytest-qt)
#   ./install.sh --no-path        # Do not modify shell profile files
#   ./install.sh --no-desktop     # Do not create a Linux .desktop entry
#   ./install.sh --uninstall      # Remove SENTINEL venv, launcher, and .desktop entry
#
# Environment overrides:
#   SENTINEL_INSTALL_DIR   Base directory for isolated venv
#   SENTINEL_BIN_DIR       Directory for the `sentinel` command launcher
#   SENTINEL_REPO_URL      Git URL used when run outside a local checkout
#   SENTINEL_PYTHON        Explicit Python 3.9+ executable to use

set -eu

REPO_URL="${SENTINEL_REPO_URL:-https://github.com/mabddev/sentinel.git}"
DATA_HOME="${XDG_DATA_HOME:-$HOME/.local/share}"
INSTALL_DIR="${SENTINEL_INSTALL_DIR:-$DATA_HOME/sentinel}"
VENV_DIR="$INSTALL_DIR/venv"
BIN_DIR="${SENTINEL_BIN_DIR:-$HOME/.local/bin}"
LAUNCHER="$BIN_DIR/sentinel"
DESKTOP_FILE="$DATA_HOME/applications/sentinel.desktop"

EDITABLE=0
INSTALL_DEV=0
UPDATE_PATH=1
CREATE_DESKTOP=1
UNINSTALL=0

say() {
    printf '%s\n' "$*"
}

err() {
    printf 'Error: %s\n' "$*" >&2
}

usage() {
    cat <<'EOF'
SENTINEL Installer (Linux / macOS / WSL / BSD)

Options:
  -e, --editable     Install local source checkout in editable mode
      --dev          Install optional development/test dependencies
      --no-path      Do not update shell profile PATH settings
      --no-desktop   Do not install a Linux desktop menu entry
      --uninstall    Uninstall SENTINEL (keeps user data and settings)
  -h, --help         Show this help message

Environment variables:
  SENTINEL_INSTALL_DIR   Where the isolated venv is stored
  SENTINEL_BIN_DIR       Where the `sentinel` command is placed
  SENTINEL_REPO_URL      Source repository URL for remote installs
  SENTINEL_PYTHON        Python 3.9+ interpreter to use
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        -e|--editable)
            EDITABLE=1
            ;;
        --dev)
            INSTALL_DEV=1
            ;;
        --no-path)
            UPDATE_PATH=0
            ;;
        --no-desktop)
            CREATE_DESKTOP=0
            ;;
        --uninstall)
            UNINSTALL=1
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            err "Unknown option: $1"
            usage >&2
            exit 1
            ;;
    esac
    shift
done

OS_NAME="$(uname -s 2>/dev/null || printf 'Unknown')"

uninstall_sentinel() {
    say "Uninstalling SENTINEL..."
    rm -f "$LAUNCHER"
    rm -rf "$VENV_DIR"
    if [ -f "$DESKTOP_FILE" ]; then
        rm -f "$DESKTOP_FILE"
    fi
    # Remove install dir only if it is now empty
    rmdir "$INSTALL_DIR" 2>/dev/null || true
    say "Removed launcher ($LAUNCHER) and virtual environment ($VENV_DIR)."
    say "Note: Your user data, logs, settings, and databases were left untouched."
}

if [ "$UNINSTALL" -eq 1 ]; then
    uninstall_sentinel
    exit 0
fi

check_python_version() {
    "$1" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 9) else 1)' >/dev/null 2>&1
}

find_python() {
    if [ -n "${SENTINEL_PYTHON:-}" ]; then
        if command -v "$SENTINEL_PYTHON" >/dev/null 2>&1 && check_python_version "$SENTINEL_PYTHON"; then
            printf '%s\n' "$SENTINEL_PYTHON"
            return 0
        fi
        err "SENTINEL_PYTHON='$SENTINEL_PYTHON' is not a valid Python 3.9+ executable."
        return 1
    fi

    for cand in python3 python3.14 python3.13 python3.12 python3.11 python3.10 python3.9 python; do
        if command -v "$cand" >/dev/null 2>&1 && check_python_version "$cand"; then
            command -v "$cand"
            return 0
        fi
    done

    return 1
}

# Detect whether install.sh is being run from inside a local checkout.
SCRIPT_DIR=""
LOCAL_SOURCE=""
case "$0" in
    /*|*/*)
        SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" 2>/dev/null && pwd || true)"
        ;;
esac
if [ -n "$SCRIPT_DIR" ] && [ -f "$SCRIPT_DIR/pyproject.toml" ] && [ -d "$SCRIPT_DIR/src/sentinel" ]; then
    LOCAL_SOURCE="$SCRIPT_DIR"
fi

# Fallback check: current working directory is the repo root.
if [ -z "$LOCAL_SOURCE" ] && [ -f "./pyproject.toml" ] && [ -d "./src/sentinel" ]; then
    LOCAL_SOURCE="$(pwd)"
fi

if [ "$EDITABLE" -eq 1 ] && [ -z "$LOCAL_SOURCE" ]; then
    err "--editable requires running install.sh from a local SENTINEL checkout."
    exit 1
fi

PYTHON_BIN="$(find_python)" || {
    err "Python 3.9 or newer is required but was not found on PATH."
    case "$OS_NAME" in
        Darwin)
            say "Install Python via Homebrew (brew install python) or https://www.python.org/downloads/"
            ;;
        Linux)
            say "Install Python 3 using your distro package manager (e.g. apt, dnf, pacman, zypper)."
            ;;
    esac
    exit 1
}

PYTHON_VER="$("$PYTHON_BIN" -c 'import platform; print(platform.python_version())')"
say "Detected OS: $OS_NAME"
say "Using Python: $PYTHON_BIN ($PYTHON_VER)"
say "Isolated venv: $VENV_DIR"
say "Launcher path: $LAUNCHER"

mkdir -p "$INSTALL_DIR" "$BIN_DIR"

# Create the isolated virtual environment without touching system Python.
USE_UV=0
if [ ! -x "$VENV_DIR/bin/python" ]; then
    say "Creating isolated virtual environment..."
    if "$PYTHON_BIN" -m venv "$VENV_DIR" 2>/dev/null; then
        :
    elif command -v uv >/dev/null 2>&1; then
        say "Standard venv module unavailable; falling back to uv venv..."
        uv venv --python "$PYTHON_BIN" "$VENV_DIR"
        USE_UV=1
    else
        err "Failed to create virtual environment with '$PYTHON_BIN -m venv'."
        case "$OS_NAME" in
            Linux)
                say "On Debian/Ubuntu, install: sudo apt install python3-venv"
                say "On Fedora/RHEL, install:   sudo dnf install python3"
                say "On Arch Linux, install:    sudo pacman -S python"
                ;;
        esac
        exit 1
    fi
fi

VENV_PYTHON="$VENV_DIR/bin/python"

# Determine install target.
if [ -n "$LOCAL_SOURCE" ]; then
    TARGET="$LOCAL_SOURCE"
    if [ "$INSTALL_DEV" -eq 1 ]; then
        TARGET="$LOCAL_SOURCE[dev]"
    fi
else
    if ! command -v git >/dev/null 2>&1; then
        err "git is required to install from $REPO_URL (or clone the repo and run ./install.sh)."
        exit 1
    fi
    TARGET="git+$REPO_URL"
    if [ "$INSTALL_DEV" -eq 1 ]; then
        TARGET="sentinel[dev] @ git+$REPO_URL"
    fi
fi

say "Installing SENTINEL into isolated environment..."
if [ "$USE_UV" -eq 1 ] || ( [ ! -x "$VENV_DIR/bin/pip" ] && ! "$VENV_PYTHON" -m pip --version >/dev/null 2>&1 && command -v uv >/dev/null 2>&1 ); then
    if [ "$EDITABLE" -eq 1 ]; then
        uv pip install --python "$VENV_PYTHON" -e "$TARGET"
    else
        uv pip install --python "$VENV_PYTHON" --upgrade "$TARGET"
    fi
else
    "$VENV_PYTHON" -m pip install --upgrade pip >/dev/null 2>&1 || true
    if [ "$EDITABLE" -eq 1 ]; then
        "$VENV_PYTHON" -m pip install -e "$TARGET"
    else
        "$VENV_PYTHON" -m pip install --upgrade "$TARGET"
    fi
fi

# The fast log reader is a ready-made file of the same release. Without it, logs are read with Python, which is slower.
VERSION="$("$VENV_PYTHON" -c 'import sentinel; print(sentinel.__version__)')"
READER_URL="https://github.com/mabddev/sentinel/releases/expanded_assets/v$VERSION"
if "$VENV_PYTHON" -m pip install --quiet --upgrade --no-index --find-links "$READER_URL" "sentinel-reader==$VERSION" >/dev/null 2>&1 ||
    { command -v uv >/dev/null 2>&1 && uv pip install --python "$VENV_PYTHON" --no-index --find-links "$READER_URL" "sentinel-reader==$VERSION" >/dev/null 2>&1; }; then
    say "Added the fast log reader."
else
    say "No fast log reader for this version or system. SENTINEL reads logs with Python instead."
fi

# Create a wrapper launcher (safe even if VENV_DIR contains spaces).
cat > "$LAUNCHER" <<EOF
#!/usr/bin/env sh
exec "$VENV_PYTHON" -m sentinel "\$@"
EOF
chmod +x "$LAUNCHER"

# Verify installation cleanly without requiring a GUI display.
INSTALLED_VER="$("$LAUNCHER" --version)"
say "Verified command: $INSTALLED_VER"

# Create a desktop menu entry on Linux when not disabled.
if [ "$OS_NAME" = "Linux" ] && [ "$CREATE_DESKTOP" -eq 1 ]; then
    mkdir -p "$(dirname -- "$DESKTOP_FILE")"
    ICON_PATH="$("$VENV_PYTHON" -c "import os, sentinel; print(os.path.join(os.path.dirname(sentinel.__file__), 'gui', 'assets', 'sentinel.png'))")"
    cat > "$DESKTOP_FILE" <<EOF
[Desktop Entry]
Type=Application
Name=SENTINEL
Comment=Finds attacks in logs, network traffic, and live systems
Exec="$LAUNCHER"
Icon=$ICON_PATH
Terminal=false
Categories=Security;System;Utility;
StartupWMClass=SENTINEL
EOF
    say "Created desktop entry: $DESKTOP_FILE"
fi

# Ensure BIN_DIR is on PATH for future shells.
add_path_line() {
    rc_file="$1"
    line="$2"
    marker="# Added by SENTINEL installer"
    if [ -f "$rc_file" ] && grep -F "$BIN_DIR" "$rc_file" >/dev/null 2>&1; then
        return 0
    fi
    mkdir -p "$(dirname -- "$rc_file")"
    {
        printf '\n%s\n' "$marker"
        printf '%s\n' "$line"
    } >> "$rc_file"
    say "Updated PATH in $rc_file"
}

case ":$PATH:" in
    *":$BIN_DIR:"*)
        say ""
        say "Success! Run 'sentinel' from any terminal (no venv activation needed)."
        ;;
    *)
        if [ "$UPDATE_PATH" -eq 1 ]; then
            SHELL_NAME="$(basename -- "${SHELL:-sh}")"
            case "$SHELL_NAME" in
                zsh)
                    add_path_line "$HOME/.zshrc" "export PATH=\"$BIN_DIR:\$PATH\""
                    ;;
                bash)
                    if [ "$OS_NAME" = "Darwin" ] && [ -f "$HOME/.bash_profile" ]; then
                        add_path_line "$HOME/.bash_profile" "export PATH=\"$BIN_DIR:\$PATH\""
                    else
                        add_path_line "$HOME/.bashrc" "export PATH=\"$BIN_DIR:\$PATH\""
                    fi
                    ;;
                fish)
                    add_path_line "$HOME/.config/fish/config.fish" "fish_add_path \"$BIN_DIR\""
                    ;;
                *)
                    add_path_line "$HOME/.profile" "export PATH=\"$BIN_DIR:\$PATH\""
                    ;;
            esac
            say ""
            say "Success! Open a new terminal (or reload your shell profile) and run 'sentinel'."
        else
            say ""
            say "Success! Add $BIN_DIR to your PATH to run 'sentinel' from anywhere:"
            say "  export PATH=\"$BIN_DIR:\$PATH\""
        fi
        ;;
esac
