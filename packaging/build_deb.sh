#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="$(python3 -c 'import magiskport; print(magiskport.__version__)' 2>/dev/null || echo '2.0.0')"
ARCH="amd64"
PKG_NAME="magiskport-studio"
BUILD_ROOT="$ROOT_DIR/dist/deb_build/${PKG_NAME}_${VERSION}_${ARCH}"

rm -rf "$BUILD_ROOT"
mkdir -p "$BUILD_ROOT/DEBIAN"
mkdir -p "$BUILD_ROOT/opt/magiskport-studio"
mkdir -p "$BUILD_ROOT/usr/bin"
mkdir -p "$BUILD_ROOT/usr/share/applications"

# Copy application bundle
if [[ -f "$ROOT_DIR/dist/magiskport-studio" ]]; then
  cp "$ROOT_DIR/dist/magiskport-studio" "$BUILD_ROOT/opt/magiskport-studio/magiskport-studio"
  chmod 0755 "$BUILD_ROOT/opt/magiskport-studio/magiskport-studio"
  cat > "$BUILD_ROOT/usr/bin/magiskport-studio" <<'EOF'
#!/usr/bin/env bash
if [[ -z "${QT_QPA_PLATFORM:-}" && "${XDG_SESSION_TYPE:-}" == "wayland" ]]; then
  export QT_QPA_PLATFORM="wayland;xcb"
fi
exec /opt/magiskport-studio/magiskport-studio "$@"
EOF
else
  cp -r "$ROOT_DIR/magiskport" "$BUILD_ROOT/opt/magiskport-studio/"
  cp "$ROOT_DIR/requirements.txt" "$ROOT_DIR/run_magiskport.sh" "$BUILD_ROOT/opt/magiskport-studio/"
  cat > "$BUILD_ROOT/usr/bin/magiskport-studio" <<'EOF'
#!/usr/bin/env bash
exec /opt/magiskport-studio/run_magiskport.sh "$@"
EOF
fi
chmod 0755 "$BUILD_ROOT/usr/bin/magiskport-studio"

cat > "$BUILD_ROOT/usr/share/applications/magiskport-studio.desktop" <<'EOF'
[Desktop Entry]
Type=Application
Name=MagiskPort Studio
Comment=Extraction exhaustive MiuiCamera & dépendances (MIO Kitchen / Magisk)
Exec=/usr/bin/magiskport-studio
Terminal=false
Categories=Utility;Development;
EOF

cat > "$BUILD_ROOT/DEBIAN/control" <<EOF
Package: ${PKG_NAME}
Version: ${VERSION}
Section: utils
Priority: optional
Architecture: ${ARCH}
Maintainer: MagiskPort Studio <noreply@example.local>
Depends: libc6, libegl1, libgl1, libxkbcommon-x11-0, libxcb-cursor0, libwayland-cursor0, qt6-wayland
Description: Extracteur exhaustif MiuiCamera pour MIO Kitchen et Magisk (100% offline)
 Analyse croisée entre deux ROMs MIO Kitchen décompressées (source et cible),
 résolution transitive complète des APKs MIUI, framework APKs/JARs, libs ELF,
 symlinks, VINTF/HAL et génération triple (ZIP Magisk, arbre ROM, rapports).
EOF

OUT_DEB="$ROOT_DIR/dist/${PKG_NAME}_${VERSION}_${ARCH}.deb"
dpkg-deb --build --root-owner-group "$BUILD_ROOT" "$OUT_DEB"
echo "Paquet .deb créé : $OUT_DEB"
