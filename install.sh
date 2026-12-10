#!/usr/bin/env bash
# revvy install.sh — install system dependencies and create the venv
#
# Usage: bash install.sh [--no-ghidra] [--no-r2] [--ghidra-ver VERSION]
#
# Supports: pacman (Arch/Ryoku), apt (Debian/Ubuntu), dnf (Fedora/RHEL),
#           zypper (openSUSE), brew (macOS)
#
# This script NEVER installs Python packages into the system Python.
# All revvy Python code runs inside the .venv managed by uv.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GHIDRA_DEFAULT_VER="11.3.2"
GHIDRA_INSTALL_DIR="/opt/ghidra"

INSTALL_GHIDRA=true
INSTALL_R2=true
GHIDRA_VER="$GHIDRA_DEFAULT_VER"

# ── Parse args ────────────────────────────────────────────────────────────────
while [[ $# -gt 0 ]]; do
    case "$1" in
        --no-ghidra)   INSTALL_GHIDRA=false ;;
        --no-r2)       INSTALL_R2=false ;;
        --ghidra-ver)  shift; GHIDRA_VER="$1" ;;
        --help|-h)
            echo "Usage: bash install.sh [--no-ghidra] [--no-r2] [--ghidra-ver VER]"
            exit 0
            ;;
        *) echo "Unknown option: $1"; exit 1 ;;
    esac
    shift
done

# ── Detect package manager ────────────────────────────────────────────────────
if command -v pacman &>/dev/null; then
    PM="pacman"
elif command -v apt-get &>/dev/null; then
    PM="apt"
elif command -v dnf &>/dev/null; then
    PM="dnf"
elif command -v zypper &>/dev/null; then
    PM="zypper"
elif command -v brew &>/dev/null; then
    PM="brew"
else
    echo "revvy install: no supported package manager found"
    echo "Install manually: Java 17+, radare2, python3.12+, curl, unzip"
    exit 1
fi

echo "revvy install: detected package manager: $PM"

# ── Helper ────────────────────────────────────────────────────────────────────
pm_install() {
    echo "revvy install: installing $*"
    case "$PM" in
        pacman)  sudo pacman -S --needed --noconfirm "$@" ;;
        apt)     sudo apt-get install -y "$@" ;;
        dnf)     sudo dnf install -y "$@" ;;
        zypper)  sudo zypper install -y "$@" ;;
        brew)    brew install "$@" ;;
    esac
}

# ── Java ──────────────────────────────────────────────────────────────────────
if ! command -v java &>/dev/null; then
    echo "revvy install: installing Java..."
    case "$PM" in
        pacman)  pm_install jdk-openjdk ;;
        apt)     pm_install default-jdk-headless ;;
        dnf)     pm_install java-17-openjdk-headless ;;
        zypper)  pm_install java-17-openjdk-headless ;;
        brew)    pm_install openjdk ;;
    esac
fi

JAVA_VER=$(java -version 2>&1 | head -1)
echo "revvy install: Java: $JAVA_VER"

# ── radare2 ───────────────────────────────────────────────────────────────────
if $INSTALL_R2 && ! command -v r2 &>/dev/null; then
    echo "revvy install: installing radare2..."
    case "$PM" in
        pacman)  pm_install radare2 ;;
        apt)     pm_install radare2 ;;
        dnf)     pm_install radare2 ;;
        zypper)  pm_install radare2 ;;
        brew)    pm_install radare2 ;;
    esac
fi

if command -v r2 &>/dev/null; then
    echo "revvy install: r2: $(r2 -v 2>&1 | head -1)"
fi

# ── UPX (optional) ────────────────────────────────────────────────────────────
if ! command -v upx &>/dev/null; then
    echo "revvy install: installing upx (optional, for packed binaries)..."
    case "$PM" in
        pacman)  pm_install upx ;;
        apt)     pm_install upx ;;
        dnf)     pm_install upx ;;
        zypper)  pm_install upx ;;
        brew)    pm_install upx ;;
    esac
fi

# ── Graphviz (optional) ───────────────────────────────────────────────────────
if ! command -v dot &>/dev/null; then
    echo "revvy install: installing graphviz (optional, for SVG diagrams)..."
    case "$PM" in
        pacman)  pm_install graphviz ;;
        apt)     pm_install graphviz ;;
        dnf)     pm_install graphviz ;;
        zypper)  pm_install graphviz ;;
        brew)    pm_install graphviz ;;
    esac
fi

# ── Ghidra ────────────────────────────────────────────────────────────────────
if $INSTALL_GHIDRA; then
    if [[ -f "$GHIDRA_INSTALL_DIR/support/analyzeHeadless" ]]; then
        echo "revvy install: Ghidra already at $GHIDRA_INSTALL_DIR"
    else
        echo "revvy install: downloading Ghidra $GHIDRA_VER..."

        # Build URL — Ghidra releases follow a consistent pattern
        # e.g. https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_11.3.2_build/ghidra_11.3.2_PUBLIC_20250415.zip
        GHIDRA_TAG="Ghidra_${GHIDRA_VER}_build"
        GHIDRA_ZIP_NAME="ghidra_${GHIDRA_VER}_PUBLIC"

        # Try to find the actual zip URL from the release page
        GHIDRA_BASE="https://github.com/NationalSecurityAgency/ghidra/releases/download/${GHIDRA_TAG}"

        TMPDIR_G="$(mktemp -d)"
        trap "rm -rf $TMPDIR_G" EXIT

        # Download with wget or curl
        DL_CMD=""
        if command -v wget &>/dev/null; then
            DL_CMD="wget -q --show-progress -O"
        elif command -v curl &>/dev/null; then
            DL_CMD="curl -L -o"
        else
            echo "revvy install: neither wget nor curl found — cannot download Ghidra"
            echo "  Download manually from https://ghidra-sre.org/ and set [extract] ghidra_dir"
            INSTALL_GHIDRA=false
        fi

        if $INSTALL_GHIDRA; then
            # Find the exact zip name from GitHub (releases may include a date stamp)
            echo "revvy install: checking GitHub release for Ghidra $GHIDRA_VER..."
            RELEASES_API="https://api.github.com/repos/NationalSecurityAgency/ghidra/releases/tags/${GHIDRA_TAG}"
            if command -v curl &>/dev/null; then
                ZIP_URL=$(curl -s "$RELEASES_API" \
                    | grep -o '"browser_download_url": *"[^"]*\.zip"' \
                    | grep -v sha256 \
                    | head -1 \
                    | cut -d'"' -f4)
                SHA_URL=$(curl -s "$RELEASES_API" \
                    | grep -o '"browser_download_url": *"[^"]*\.zip\.sha256"' \
                    | head -1 \
                    | cut -d'"' -f4)
            else
                ZIP_URL=""
                SHA_URL=""
            fi

            if [[ -z "$ZIP_URL" ]]; then
                echo "revvy install: could not determine Ghidra zip URL from GitHub API"
                echo "  Set [extract] ghidra_dir in ~/.config/revvy/config.toml to your Ghidra path"
            else
                ZIPFILE="$TMPDIR_G/ghidra.zip"
                $DL_CMD "$ZIPFILE" "$ZIP_URL"

                # Verify SHA-256 if available
                if [[ -n "$SHA_URL" ]]; then
                    SHAFILE="$TMPDIR_G/ghidra.zip.sha256"
                    $DL_CMD "$SHAFILE" "$SHA_URL"
                    EXPECTED=$(cat "$SHAFILE" | awk '{print $1}')
                    if command -v sha256sum &>/dev/null; then
                        ACTUAL=$(sha256sum "$ZIPFILE" | awk '{print $1}')
                    elif command -v shasum &>/dev/null; then
                        ACTUAL=$(shasum -a 256 "$ZIPFILE" | awk '{print $1}')
                    else
                        ACTUAL="$EXPECTED"
                    fi
                    if [[ "$EXPECTED" != "$ACTUAL" ]]; then
                        echo "revvy install: SHA-256 mismatch! Aborting."
                        rm -f "$ZIPFILE"
                        exit 1
                    fi
                    echo "revvy install: SHA-256 verified"
                fi

                echo "revvy install: extracting Ghidra to $GHIDRA_INSTALL_DIR ..."
                sudo mkdir -p "$GHIDRA_INSTALL_DIR"
                sudo unzip -q "$ZIPFILE" -d /opt/
                # Rename the versioned dir to canonical name
                EXTRACTED=$(ls /opt/ | grep "^ghidra_" | sort -r | head -1)
                if [[ -n "$EXTRACTED" && "/opt/$EXTRACTED" != "$GHIDRA_INSTALL_DIR" ]]; then
                    sudo mv "/opt/$EXTRACTED" "$GHIDRA_INSTALL_DIR"
                fi
                echo "revvy install: Ghidra installed at $GHIDRA_INSTALL_DIR"
            fi
        fi
    fi
fi

# ── uv ────────────────────────────────────────────────────────────────────────
if ! command -v uv &>/dev/null; then
    echo "revvy install: installing uv..."
    curl -LsSf https://astral.sh/uv/install.sh | sh
    export PATH="$HOME/.local/bin:$PATH"
fi

# ── Python venv ───────────────────────────────────────────────────────────────
cd "$SCRIPT_DIR"
echo "revvy install: creating .venv with uv..."
uv venv --python 3.12 .venv
uv pip install --editable .

# ── Wrapper shim ──────────────────────────────────────────────────────────────
SHIM="$HOME/.local/bin/revvy"
mkdir -p "$(dirname "$SHIM")"
cat > "$SHIM" <<SHIMEOF
#!/usr/bin/env bash
exec "$SCRIPT_DIR/.venv/bin/python" -m revvy.cli "\$@"
SHIMEOF
chmod +x "$SHIM"
echo "revvy install: shim created at $SHIM"

# ── Summary ───────────────────────────────────────────────────────────────────
echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  revvy installed successfully"
echo ""
echo "  Usage:  revvy doctor      (check environment)"
echo "          revvy run <binary>"
echo ""
echo "  Config: ~/.config/revvy/config.toml"
if $INSTALL_GHIDRA && [[ -f "$GHIDRA_INSTALL_DIR/support/analyzeHeadless" ]]; then
    echo "  Ghidra: $GHIDRA_INSTALL_DIR"
else
    echo "  Ghidra: not installed — set [extract] ghidra_dir in config.toml"
fi
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
