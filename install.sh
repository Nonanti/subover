#!/bin/bash

set -e

REPO_URL="https://github.com/Nonantiy/subover"
INSTALL_DIR="/usr/local/bin"
BINARY_NAME="subover"

echo "╔══════════════════════════════════════════════════════════╗"
echo "║            SUBOVER - INSTALLER                   ║"
echo "╚══════════════════════════════════════════════════════════╝"
echo

# Detect OS
OS=$(uname -s | tr '[:upper:]' '[:lower:]')
ARCH=$(uname -m)

case "$OS" in
    linux*)
        PLATFORM="linux"
        ;;
    darwin*)
        PLATFORM="macos"
        ;;
    *)
        echo "[!] Unsupported OS: $OS"
        exit 1
        ;;
esac

echo "[+] Detected platform: $PLATFORM-$ARCH"

# Method 1: Try to download pre-built binary
echo "[+] Checking for pre-built binaries..."
LATEST_RELEASE=$(curl -s https://api.github.com/repos/Nonantiy/subover/releases/latest 2>/dev/null | grep '"tag_name":' | sed -E 's/.*"([^"]+)".*/\1/' || echo "")

if [ ! -z "$LATEST_RELEASE" ]; then
    echo "[+] Found latest release: $LATEST_RELEASE"
    DOWNLOAD_URL="https://github.com/Nonantiy/subover/releases/download/${LATEST_RELEASE}/subover-${PLATFORM}-amd64"

    echo "[+] Downloading binary..."
    if curl -L -o "/tmp/${BINARY_NAME}" "$DOWNLOAD_URL" 2>/dev/null; then
        chmod +x "/tmp/${BINARY_NAME}"
        echo "[+] Installing to ${INSTALL_DIR}..."
        sudo mv "/tmp/${BINARY_NAME}" "${INSTALL_DIR}/"
        echo "[✓] Installation complete!"
        echo
        echo "Usage: subover -d example.com"
        exit 0
    fi
fi

# Method 2: Build from source
echo "[+] Pre-built binary not found. Building from source..."

# Check for Rust
if ! command -v cargo &> /dev/null; then
    echo "[+] Rust not found. Installing..."
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
    source $HOME/.cargo/env
fi

# Check for Git
if ! command -v git &> /dev/null; then
    echo "[!] Git is required. Please install git first."
    exit 1
fi

# Clone and build
TEMP_DIR=$(mktemp -d)
cd "$TEMP_DIR"

echo "[+] Cloning repository..."
git clone "$REPO_URL" . 2>/dev/null || {
    echo "[!] Failed to clone repository"
    exit 1
}

echo "[+] Building binary (this may take a few minutes)..."
cargo build --release --quiet

echo "[+] Installing to ${INSTALL_DIR}..."
sudo cp "target/release/${BINARY_NAME}" "${INSTALL_DIR}/"
sudo chmod +x "${INSTALL_DIR}/${BINARY_NAME}"

# Cleanup
cd /
rm -rf "$TEMP_DIR"

echo
echo "╔══════════════════════════════════════════════════════════╗"
echo "║            ✓ INSTALLATION COMPLETE!                     ║"
echo "╚══════════════════════════════════════════════════════════╝"
echo
echo "Usage examples:"
echo "  subover -d example.com"
echo "  subover -d example.com --use-apis --verify"
echo "  subover --help"
echo
echo "Happy hunting!"