#!/usr/bin/env bash
# Builds universal (arm64 + x86_64) MIT Swift artifacts for macOS NetworkExtension:
#   1. io.zastava.desktop.packet-tunnel.systemextension (NEPacketTunnelProvider)
#   2. libzastava_ne_host.dylib (in-process OSSystemExtensionManager + NETunnelProviderManager dylib)
#
# Runs only when `--build` is passed or `APPLE_SIGNING_ENABLED=true`.
# When Apple Developer ID signing is disabled (and `--build` is omitted), exits 0 cleanly.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
SRC_DIR="$REPO_ROOT/src-tauri/macos/ZastavaPacketTunnel"
HOST_SRC_DIR="$REPO_ROOT/src-tauri/macos/ZastavaNeHost"
TUN2SOCKS_DIR="$REPO_ROOT/src-tauri/macos/zastava-tun2socks"

FORCE_BUILD=false
OUT_DIR=""
APP_BUNDLE=""
SIGN_IDENTITY="${ZASTAVA_APPLE_SIGNING_IDENTITY:-${APPLE_SIGNING_IDENTITY:-}}"
TEAM_ID="${TEAM_ID:-${ZASTAVA_APPLE_TEAM_ID:-${APPLE_TEAM_ID:-}}}"
SYSEXT_PROFILE_PATH=""
DEPLOYMENT_TARGET="12.0"

while [ $# -gt 0 ]; do
  case "$1" in
    --build)
      FORCE_BUILD=true
      shift
      ;;
    --out-dir)
      OUT_DIR="${2:?--out-dir requires a path}"
      shift 2
      ;;
    --app-bundle)
      APP_BUNDLE="${2:?--app-bundle requires a path}"
      shift 2
      ;;
    --sign)
      SIGN_IDENTITY="${2:?--sign requires an identity}"
      shift 2
      ;;
    --sysext-profile)
      SYSEXT_PROFILE_PATH="${2:?--sysext-profile requires a path}"
      shift 2
      ;;
    --team-id)
      TEAM_ID="${2:?--team-id requires a team ID}"
      shift 2
      ;;
    --help|-h)
      cat <<'EOF'
Usage: scripts/build-macos-sysext.sh [--build] [--out-dir DIR] [--app-bundle APP_PATH] [--sign ID] [--sysext-profile PATH] [--team-id TEAM_ID]
EOF
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

APPLE_FLAG="$(printf '%s' "${APPLE_SIGNING_ENABLED:-}" | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]')"
if [ "$FORCE_BUILD" != "true" ] && [ "$APPLE_FLAG" != "true" ]; then
  echo "build-macos-sysext.sh: APPLE_SIGNING_ENABLED!=true and --build not set; skipping System Extension build."
  exit 0
fi

if [ "$(uname -s)" != "Darwin" ]; then
  echo "build-macos-sysext.sh requires macOS (Darwin)." >&2
  exit 1
fi

for req in \
  "$SRC_DIR/main.swift" \
  "$SRC_DIR/PacketTunnelProvider.swift" \
  "$SRC_DIR/Info.plist" \
  "$SRC_DIR/ZastavaPacketTunnel.entitlements" \
  "$SRC_DIR/ZastavaApp.entitlements" \
  "$HOST_SRC_DIR/main.swift" \
  "$TUN2SOCKS_DIR/Cargo.toml" \
  "$TUN2SOCKS_DIR/ZastavaTun2Socks.h"; do
  if [ ! -f "$req" ]; then
    echo "Missing required macOS NetworkExtension source file: $req" >&2
    exit 1
  fi
done

if [ -z "$OUT_DIR" ]; then
  OUT_DIR="${RUNNER_TEMP:-$REPO_ROOT/.ci-macos-sysext}"
fi
mkdir -p "$OUT_DIR"

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/zastava-sysext-build.XXXXXX")"
trap 'rm -rf "$WORK_DIR"' EXIT

BUNDLE_NAME="io.zastava.desktop.packet-tunnel.systemextension"
BUNDLE_DIR="$OUT_DIR/$BUNDLE_NAME"
rm -rf "$BUNDLE_DIR"
mkdir -p "$BUNDLE_DIR/Contents/MacOS"

SWIFT_SOURCES=(
  "$SRC_DIR/main.swift"
  "$SRC_DIR/PacketTunnelProvider.swift"
)

REQ_ARCH="${ARCHS:-}"
case "$REQ_ARCH" in
  arm64|aarch64)
    TARGET_ARCHS=("arm64")
    ;;
  x86_64)
    TARGET_ARCHS=("x86_64")
    ;;
  "")
    TARGET_ARCHS=("arm64" "x86_64")
    ;;
  *)
    echo "Unsupported ARCHS='$REQ_ARCH' (expected arm64, x86_64, or unset for universal)" >&2
    exit 2
    ;;
esac

build_tun2socks_arch() {
  local swift_arch="$1"
  local rust_target
  if [ "$swift_arch" = "arm64" ]; then
    rust_target="aarch64-apple-darwin"
  else
    rust_target="x86_64-apple-darwin"
  fi
  echo "Building libzastava_tun2socks.a ($rust_target)..."
  cargo build --release --manifest-path "$TUN2SOCKS_DIR/Cargo.toml" --target "$rust_target"
  cp -f "$TUN2SOCKS_DIR/target/$rust_target/release/libzastava_tun2socks.a" \
    "$WORK_DIR/libzastava_tun2socks-${swift_arch}.a"
}

TUN_LIBS=()
for arch in "${TARGET_ARCHS[@]}"; do
  build_tun2socks_arch "$arch"
  TUN_LIBS+=("$WORK_DIR/libzastava_tun2socks-${arch}.a")
done

if [ "${#TUN_LIBS[@]}" -eq 2 ]; then
  echo "Creating universal libzastava_tun2socks.a via lipo..."
  lipo -create "${TUN_LIBS[@]}" -output "$WORK_DIR/libzastava_tun2socks.a"
else
  cp -f "${TUN_LIBS[0]}" "$WORK_DIR/libzastava_tun2socks.a"
fi

SYSEXT_BINS=()
HOST_DYLIBS=()
for arch in "${TARGET_ARCHS[@]}"; do
  echo "Compiling ZastavaPacketTunnel (${arch}-apple-macosx${DEPLOYMENT_TARGET})..."
  swiftc \
    -O \
    -module-name ZastavaPacketTunnel \
    -target "${arch}-apple-macosx${DEPLOYMENT_TARGET}" \
    -import-objc-header "$TUN2SOCKS_DIR/ZastavaTun2Socks.h" \
    "${SWIFT_SOURCES[@]}" \
    -L "$WORK_DIR" \
    -lzastava_tun2socks \
    -framework Foundation \
    -framework NetworkExtension \
    -o "$WORK_DIR/ZastavaPacketTunnel-${arch}"
  SYSEXT_BINS+=("$WORK_DIR/ZastavaPacketTunnel-${arch}")

  echo "Compiling libzastava_ne_host.dylib (${arch}-apple-macosx${DEPLOYMENT_TARGET})..."
  swiftc \
    -O \
    -parse-as-library \
    -emit-library \
    -module-name ZastavaNeHost \
    -target "${arch}-apple-macosx${DEPLOYMENT_TARGET}" \
    -Xlinker -install_name -Xlinker "@rpath/libzastava_ne_host.dylib" \
    "$HOST_SRC_DIR/main.swift" \
    -framework Foundation \
    -framework NetworkExtension \
    -framework SystemExtensions \
    -o "$WORK_DIR/libzastava_ne_host-${arch}.dylib"
  HOST_DYLIBS+=("$WORK_DIR/libzastava_ne_host-${arch}.dylib")
done

if [ "${#SYSEXT_BINS[@]}" -eq 2 ]; then
  echo "Creating universal ZastavaPacketTunnel Mach-O binary via lipo..."
  lipo -create "${SYSEXT_BINS[@]}" -output "$BUNDLE_DIR/Contents/MacOS/ZastavaPacketTunnel"
else
  cp -f "${SYSEXT_BINS[0]}" "$BUNDLE_DIR/Contents/MacOS/ZastavaPacketTunnel"
fi
chmod 0755 "$BUNDLE_DIR/Contents/MacOS/ZastavaPacketTunnel"

HOST_DYLIB="$OUT_DIR/libzastava_ne_host.dylib"
rm -f "$HOST_DYLIB"
if [ "${#HOST_DYLIBS[@]}" -eq 2 ]; then
  echo "Creating universal libzastava_ne_host.dylib Mach-O library via lipo..."
  lipo -create "${HOST_DYLIBS[@]}" -output "$HOST_DYLIB"
else
  cp -f "${HOST_DYLIBS[0]}" "$HOST_DYLIB"
fi
chmod 0755 "$HOST_DYLIB"

# Render Info.plist: resolve Xcode-style placeholders for direct swiftc bundling.
APP_VERSION="$(node -e 'process.stdout.write(JSON.parse(require("fs").readFileSync(process.argv[1],"utf8")).version)' "$REPO_ROOT/src-tauri/tauri.conf.json" 2>/dev/null || printf '5.0.0')"

node -e '
  const fs = require("fs");
  let plist = fs.readFileSync(process.argv[1], "utf8");
  plist = plist.replace(/\$\(PRODUCT_MODULE_NAME\)/g, "ZastavaPacketTunnel");
  plist = plist.replace(
    /(<key>CFBundleShortVersionString<\/key>\s*<string>)[^<]*(<\/string>)/,
    `$1${process.argv[2]}$2`
  );
  fs.writeFileSync(process.argv[3], plist, "utf8");
' "$SRC_DIR/Info.plist" "$APP_VERSION" "$BUNDLE_DIR/Contents/Info.plist"

if [ -n "$SYSEXT_PROFILE_PATH" ] && [ -f "$SYSEXT_PROFILE_PATH" ]; then
  cp -f "$SYSEXT_PROFILE_PATH" "$BUNDLE_DIR/Contents/embedded.provisionprofile"
  chmod 0644 "$BUNDLE_DIR/Contents/embedded.provisionprofile"
elif [ -n "${APPLE_PROVISIONING_PROFILE_SYSEXT_B64:-}" ]; then
  printf '%s' "$APPLE_PROVISIONING_PROFILE_SYSEXT_B64" | tr -d '\r\n ' | base64 --decode > "$BUNDLE_DIR/Contents/embedded.provisionprofile"
  chmod 0644 "$BUNDLE_DIR/Contents/embedded.provisionprofile"
fi

if [ -n "$SIGN_IDENTITY" ]; then
  if [ "$SIGN_IDENTITY" = "-" ]; then
    echo "Ad-hoc signing $BUNDLE_NAME and libzastava_ne_host.dylib (local test mode, no restricted entitlements)..."
    codesign --force -s - "$BUNDLE_DIR"
    codesign --force -s - "$HOST_DYLIB"
  else
    SIGN_ENTITLEMENTS="$SRC_DIR/ZastavaPacketTunnel.entitlements"
    if [ -n "$TEAM_ID" ]; then
      SIGN_ENTITLEMENTS="$WORK_DIR/ZastavaPacketTunnel.entitlements"
      cp -f "$SRC_DIR/ZastavaPacketTunnel.entitlements" "$SIGN_ENTITLEMENTS"
      /usr/libexec/PlistBuddy -c "Delete :com.apple.application-identifier" "$SIGN_ENTITLEMENTS" >/dev/null 2>&1 || true
      /usr/libexec/PlistBuddy -c "Add :com.apple.application-identifier string ${TEAM_ID}.io.zastava.desktop.packet-tunnel" "$SIGN_ENTITLEMENTS"
      /usr/libexec/PlistBuddy -c "Delete :com.apple.developer.team-identifier" "$SIGN_ENTITLEMENTS" >/dev/null 2>&1 || true
      /usr/libexec/PlistBuddy -c "Add :com.apple.developer.team-identifier string ${TEAM_ID}" "$SIGN_ENTITLEMENTS"
    fi
    echo "Developer ID signing $BUNDLE_NAME and libzastava_ne_host.dylib with identity '$SIGN_IDENTITY'..."
    codesign --force --options runtime --timestamp --entitlements "$SIGN_ENTITLEMENTS" -s "$SIGN_IDENTITY" "$BUNDLE_DIR"
    codesign --force --options runtime --timestamp -s "$SIGN_IDENTITY" "$HOST_DYLIB"
  fi
fi

if [ -n "$APP_BUNDLE" ]; then
  if [ ! -d "$APP_BUNDLE/Contents" ]; then
    echo "Invalid --app-bundle path (missing Contents/): $APP_BUNDLE" >&2
    exit 1
  fi
  DEST_DIR="$APP_BUNDLE/Contents/Library/SystemExtensions"
  mkdir -p "$DEST_DIR"
  rm -rf "$DEST_DIR/$BUNDLE_NAME"
  cp -R "$BUNDLE_DIR" "$DEST_DIR/$BUNDLE_NAME"
  echo "Installed $BUNDLE_NAME -> $DEST_DIR/$BUNDLE_NAME"

  rm -f "$APP_BUNDLE/Contents/MacOS/zastava-ne-host"
  mkdir -p "$APP_BUNDLE/Contents/Frameworks"
  cp -f "$HOST_DYLIB" "$APP_BUNDLE/Contents/Frameworks/libzastava_ne_host.dylib"
  chmod 0755 "$APP_BUNDLE/Contents/Frameworks/libzastava_ne_host.dylib"
  echo "Installed libzastava_ne_host.dylib -> $APP_BUNDLE/Contents/Frameworks/libzastava_ne_host.dylib"
fi

echo "Built System Extension: $BUNDLE_DIR"
echo "Built NE Host Dylib: $HOST_DYLIB"
