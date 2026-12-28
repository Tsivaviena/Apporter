#!/usr/bin/env bash
set -euo pipefail

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$APP_DIR"

echo "=== Installation de MagiskPort Studio pour Ubuntu 25.x ==="

if command -v apt-get >/dev/null 2>&1; then
  echo "- Installation des bibliothèques système Qt6 / Wayland / Python..."
  sudo apt-get update
  sudo apt-get install -y \
    python3 python3-venv python3-pip \
    libegl1 libgl1 libxkbcommon-x11-0 libxcb-cursor0 \
    libwayland-cursor0 qt6-wayland \
    binutils patchelf
fi

# PEP 668 compliant isolated virtual environment
echo "- Création de l'environnement virtuel .venv..."
python3 -m venv "$APP_DIR/.venv"
"$APP_DIR/.venv/bin/python" -m pip install --upgrade pip
"$APP_DIR/.venv/bin/pip" install -r "$APP_DIR/requirements.txt"

chmod +x "$APP_DIR/run_magiskport.sh"

# Install desktop launcher for current user
DESKTOP_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/applications"
mkdir -p "$DESKTOP_DIR"
sed "s|@APP_DIR@|$APP_DIR|g" "$APP_DIR/magiskport-studio.desktop" > "$DESKTOP_DIR/magiskport-studio.desktop"
chmod +x "$DESKTOP_DIR/magiskport-studio.desktop"

echo ""
echo "Installation terminée ! Lancez l'application avec :"
echo "  ./run_magiskport.sh"
echo "ou depuis le menu d'applications Ubuntu : MagiskPort Studio"
