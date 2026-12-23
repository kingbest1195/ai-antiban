#!/usr/bin/env bash
# Builds universal (arm64 + x86_64) MIT Swift artifacts for macOS NetworkExtension:
#   1. io.zastava.desktop.packet-tunnel.systemextension (NEPacketTunnelProvider)
#   2. zastava-ne-host (OSSystemExtensionManager + NETunnelProviderManager CLI host)
#
# Runs only when `--build` is passed or `APPLE_SIGNING_ENABLED=true`.
# When Apple Developer ID signing is disabled (and `--build` is omitted), exits 0 cleanly.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
SRC_DIR="$REPO_ROOT/src-tauri/macos/ZastavaPacketTunnel"
HOST_SRC_DIR="$REPO_ROOT/src-tauri/macos/ZastavaNeHost"

FORCE_BUILD=false
OUT_DIR=""
APP_BUNDLE=""
SIGN_IDENTITY="${ZASTAVA_APPLE_SIGNING_IDENTITY:-${APPLE_SIGNING_IDENTITY:-}}"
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
    --help|-h)
      cat <<'EOF'
Usage: scripts/build-macos-sysext.sh [--build] [--out-dir DIR] [--app-bundle APP_PATH] [--sign ID] [--sysext-profile PATH]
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
  "$HOST_SRC_DIR/main.swift"; do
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

echo "Compiling ZastavaPacketTunnel (arm64-apple-macosx${DEPLOYMENT_TARGET})..."
swiftc \
  -O \
  -module-name ZastavaPacketTunnel \
  -target "arm64-apple-macosx${DEPLOYMENT_TARGET}" \
  "${SWIFT_SOURCES[@]}" \
  -framework Foundation \
  -framework NetworkExtension \
  -o "$WORK_DIR/ZastavaPacketTunnel-arm64"

echo "Compiling ZastavaPacketTunnel (x86_64-apple-macosx${DEPLOYMENT_TARGET})..."
swiftc \
  -O \
  -module-name ZastavaPacketTunnel \
  -target "x86_64-apple-macosx${DEPLOYMENT_TARGET}" \
  "${SWIFT_SOURCES[@]}" \
  -framework Foundation \
  -framework NetworkExtension \
  -o "$WORK_DIR/ZastavaPacketTunnel-x86_64"

echo "Creating universal ZastavaPacketTunnel Mach-O binary via lipo..."
lipo -create \
  "$WORK_DIR/ZastavaPacketTunnel-arm64" \
  "$WORK_DIR/ZastavaPacketTunnel-x86_64" \
  -output "$BUNDLE_DIR/Contents/MacOS/ZastavaPacketTunnel"
chmod 0755 "$BUNDLE_DIR/Contents/MacOS/ZastavaPacketTunnel"

HOST_BIN="$OUT_DIR/zastava-ne-host"
rm -f "$HOST_BIN"

echo "Compiling ZastavaNeHost (arm64-apple-macosx${DEPLOYMENT_TARGET})..."
swiftc \
  -O \
  -module-name ZastavaNeHost \
  -target "arm64-apple-macosx${DEPLOYMENT_TARGET}" \
  "$HOST_SRC_DIR/main.swift" \
  -framework Foundation \
  -framework NetworkExtension \
  -framework SystemExtensions \
  -o "$WORK_DIR/zastava-ne-host-arm64"

echo "Compiling ZastavaNeHost (x86_64-apple-macosx${DEPLOYMENT_TARGET})..."
swiftc \
  -O \
  -module-name ZastavaNeHost \
  -target "x86_64-apple-macosx${DEPLOYMENT_TARGET}" \
  "$HOST_SRC_DIR/main.swift" \
  -framework Foundation \
  -framework NetworkExtension \
  -framework SystemExtensions \
  -o "$WORK_DIR/zastava-ne-host-x86_64"

echo "Creating universal zastava-ne-host Mach-O binary via lipo..."
lipo -create \
  "$WORK_DIR/zastava-ne-host-arm64" \
  "$WORK_DIR/zastava-ne-host-x86_64" \
  -output "$HOST_BIN"
chmod 0755 "$HOST_BIN"

# Render Info.plist: resolve Xcode-style placeholders for direct swiftc bundling.
TEAM_ID="${ZASTAVA_APPLE_TEAM_ID:-${APPLE_TEAM_ID:-}}"
TEAM_PREFIX=""
if [ -n "$TEAM_ID" ]; then
  TEAM_PREFIX="${TEAM_ID}."
fi

APP_VERSION="$(node -e 'process.stdout.write(JSON.parse(require("fs").readFileSync(process.argv[1],"utf8")).version)' "$REPO_ROOT/src-tauri/tauri.conf.json" 2>/dev/null || printf '5.0.0')"

node -e '
  const fs = require("fs");
  let plist = fs.readFileSync(process.argv[1], "utf8");
  plist = plist.replace(/\$\(PRODUCT_MODULE_NAME\)/g, "ZastavaPacketTunnel");
  plist = plist.replace(/\$\(TeamIdentifierPrefix\)/g, process.argv[2]);
  plist = plist.replace(
    /(<key>CFBundleShortVersionString<\/key>\s*<string>)[^<]*(<\/string>)/,
    `$1${process.argv[3]}$2`
  );
  fs.writeFileSync(process.argv[4], plist, "utf8");
' "$SRC_DIR/Info.plist" "$TEAM_PREFIX" "$APP_VERSION" "$BUNDLE_DIR/Contents/Info.plist"

if [ -n "$SYSEXT_PROFILE_PATH" ] && [ -f "$SYSEXT_PROFILE_PATH" ]; then
  cp -f "$SYSEXT_PROFILE_PATH" "$BUNDLE_DIR/Contents/embedded.provisionprofile"
  chmod 0644 "$BUNDLE_DIR/Contents/embedded.provisionprofile"
elif [ -n "${APPLE_PROVISIONING_PROFILE_SYSEXT_B64:-}" ]; then
  printf '%s' "$APPLE_PROVISIONING_PROFILE_SYSEXT_B64" | tr -d '\r\n ' | base64 --decode > "$BUNDLE_DIR/Contents/embedded.provisionprofile"
  chmod 0644 "$BUNDLE_DIR/Contents/embedded.provisionprofile"
fi

if [ -n "$SIGN_IDENTITY" ]; then
  if [ "$SIGN_IDENTITY" = "-" ]; then
    echo "Ad-hoc signing $BUNDLE_NAME and zastava-ne-host (local test mode, no restricted entitlements)..."
    codesign --force -s - "$BUNDLE_DIR"
    codesign --force -s - "$HOST_BIN"
  else
    echo "Developer ID signing $BUNDLE_NAME and zastava-ne-host with identity '$SIGN_IDENTITY'..."
    codesign --force --options runtime --timestamp --entitlements "$SRC_DIR/ZastavaPacketTunnel.entitlements" -s "$SIGN_IDENTITY" "$BUNDLE_DIR"
    codesign --force --options runtime --timestamp --entitlements "$SRC_DIR/ZastavaApp.entitlements" -s "$SIGN_IDENTITY" "$HOST_BIN"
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

  mkdir -p "$APP_BUNDLE/Contents/MacOS"
  cp -f "$HOST_BIN" "$APP_BUNDLE/Contents/MacOS/zastava-ne-host"
  chmod 0755 "$APP_BUNDLE/Contents/MacOS/zastava-ne-host"
  echo "Installed zastava-ne-host -> $APP_BUNDLE/Contents/MacOS/zastava-ne-host"
fi

echo "Built System Extension: $BUNDLE_DIR"
echo "Built NE Host Helper: $HOST_BIN"
