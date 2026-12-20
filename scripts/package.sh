#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

VERSION="0.1.0"
DIST="$ROOT/dist"
mkdir -p "$DIST"

echo "==> Building Linux release binary"
cargo build --release

echo "==> Building Windows x86_64 binary"
export CC_x86_64_pc_windows_gnu="${CC_x86_64_pc_windows_gnu:-x86_64-w64-mingw32-gcc}"
export AR_x86_64_pc_windows_gnu="${AR_x86_64_pc_windows_gnu:-x86_64-w64-mingw32-ar}"
cargo build --release --target x86_64-pc-windows-gnu

LINUX_BIN="$ROOT/target/release/youju"
WIN_BIN="$ROOT/target/x86_64-pc-windows-gnu/release/youju.exe"

echo "==> Creating Windows zip"
WIN_STAGE="$DIST/youju-${VERSION}-windows-x86_64"
rm -rf "$WIN_STAGE"
mkdir -p "$WIN_STAGE"
cp "$WIN_BIN" "$WIN_STAGE/youju.exe"
cp "$ROOT/packaging/windows/youju.toml" "$WIN_STAGE/youju.toml"
cp "$ROOT/README.md" "$WIN_STAGE/README.md"
cp "$ROOT/youju.toml.example" "$WIN_STAGE/youju.toml.example"
(
  cd "$DIST"
  rm -f "youju-${VERSION}-windows-x86_64.zip"
  zip -r "youju-${VERSION}-windows-x86_64.zip" "youju-${VERSION}-windows-x86_64"
)

echo "==> Building DEB"
DEB_ROOT="$DIST/deb-root"
rm -rf "$DEB_ROOT"
mkdir -p "$DEB_ROOT/DEBIAN"
mkdir -p "$DEB_ROOT/usr/bin"
mkdir -p "$DEB_ROOT/etc/youju"
mkdir -p "$DEB_ROOT/usr/lib/systemd/system"
mkdir -p "$DEB_ROOT/var/lib/youju"
install -m 755 "$LINUX_BIN" "$DEB_ROOT/usr/bin/youju"
install -m 640 "$ROOT/packaging/linux/youju.toml" "$DEB_ROOT/etc/youju/youju.toml"
install -m 644 "$ROOT/packaging/systemd/youju.service" "$DEB_ROOT/usr/lib/systemd/system/youju.service"
install -m 644 "$ROOT/packaging/debian/control" "$DEB_ROOT/DEBIAN/control"
install -m 755 "$ROOT/packaging/debian/postinst" "$DEB_ROOT/DEBIAN/postinst"
install -m 644 "$ROOT/packaging/debian/conffiles" "$DEB_ROOT/DEBIAN/conffiles"
fakeroot dpkg-deb --build "$DEB_ROOT" "$DIST/youju_${VERSION}_amd64.deb"

echo "==> Building RPM"
RPM_TOP="$DIST/rpmbuild"
rm -rf "$RPM_TOP"
mkdir -p "$RPM_TOP"/{BUILD,RPMS,SOURCES,SPECS,SRPMS}
cp "$LINUX_BIN" "$RPM_TOP/SOURCES/youju"
cp "$ROOT/packaging/linux/youju.toml" "$RPM_TOP/SOURCES/youju.toml"
cp "$ROOT/packaging/systemd/youju.service" "$RPM_TOP/SOURCES/youju.service"
cp "$ROOT/packaging/rpm/youju.spec" "$RPM_TOP/SPECS/youju.spec"
rpmbuild --define "_topdir $RPM_TOP" -bb "$RPM_TOP/SPECS/youju.spec"
find "$RPM_TOP/RPMS" -name '*.rpm' -exec cp {} "$DIST/" \;

echo "==> Artifacts"
ls -l "$DIST"/*.zip "$DIST"/*.deb "$DIST"/*.rpm
