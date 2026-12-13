#!/usr/bin/env bash
# Assemble the single-entry AgDeck distribution directory on macOS and Linux.
#
# Builds release binaries (unless --skip-build is passed) and stages a clean
# single-entry layout where users only ever launch `agdeck`, while internal
# helpers live under `bin/`:
#
#   dist/AgDeck/
#   ├── agdeck
#   └── bin/
#       ├── agdeck-tray
#       └── ag-patcher
#
# Compatible with macOS default Bash 3.2+ and Linux Bash 4/5+.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd -P)"

usage() {
  cat <<'EOF'
Usage: ./scripts/package-release.sh [OPTIONS]

Build and stage AgDeck for macOS (menu bar app and CLI) or Linux (CLI).

Options:
  --skip-build            Reuse existing compiled binaries instead of running cargo build
  --profile <MODE>        Cargo profile: release (default) or debug
  --target <TRIPLE>       Optional Rust target triple (e.g. aarch64-apple-darwin,
                          x86_64-apple-darwin, x86_64-unknown-linux-gnu)
  --universal             macOS only: build arm64 + x86_64 and combine with lipo
  --out-dir <DIR>         Output directory (default: <repo>/dist/AgDeck)
  --include-docs          Copy LICENSE, README.md, and README_EN.md into the bundle
  --archive               Also create a .tar.gz archive at <out-dir>.tar.gz (implies --include-docs)
  --archive-path <FILE>   Also create a .tar.gz archive at FILE (implies --include-docs)
  -h, --help              Show this help message and exit

Examples:
  # Standard local release build on macOS or Linux -> dist/AgDeck/
  ./scripts/package-release.sh

  # macOS Universal Binary (Apple Silicon + Intel) + tarball
  ./scripts/package-release.sh --universal --archive

  # Linux release build + tarball
  ./scripts/package-release.sh --archive

  # Target-specific staging for CI/Release pipelines
  ./scripts/package-release.sh --skip-build --target x86_64-unknown-linux-gnu \
    --out-dir dist/agdeck-linux-x64 --archive-path dist/agdeck-linux-x64.tar.gz
EOF
}

SKIP_BUILD=0
PROFILE="release"
TARGET_TRIPLE=""
UNIVERSAL=0
OUT_DIR=""
INCLUDE_DOCS=0
MAKE_ARCHIVE=0
ARCHIVE_PATH=""

while [ $# -gt 0 ]; do
  case "$1" in
    --skip-build)
      SKIP_BUILD=1
      shift
      ;;
    --profile)
      if [ $# -lt 2 ]; then
        echo "Error: --profile requires an argument (release or debug)" >&2
        exit 2
      fi
      PROFILE="$2"
      shift 2
      ;;
    --target)
      if [ $# -lt 2 ]; then
        echo "Error: --target requires a Rust target triple" >&2
        exit 2
      fi
      TARGET_TRIPLE="$2"
      shift 2
      ;;
    --universal)
      UNIVERSAL=1
      shift
      ;;
    --out-dir)
      if [ $# -lt 2 ]; then
        echo "Error: --out-dir requires a directory path" >&2
        exit 2
      fi
      OUT_DIR="$2"
      shift 2
      ;;
    --include-docs)
      INCLUDE_DOCS=1
      shift
      ;;
    --archive)
      MAKE_ARCHIVE=1
      INCLUDE_DOCS=1
      shift
      ;;
    --archive-path)
      if [ $# -lt 2 ]; then
        echo "Error: --archive-path requires an output .tar.gz path" >&2
        exit 2
      fi
      MAKE_ARCHIVE=1
      INCLUDE_DOCS=1
      ARCHIVE_PATH="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Error: unknown option '$1' (run with --help for usage)" >&2
      exit 2
      ;;
  esac
done

HOST_OS="$(uname -s)"
case "${HOST_OS}" in
  Darwin)
    PLATFORM="macos"
    ;;
  Linux)
    PLATFORM="linux"
    ;;
  MINGW*|MSYS*|CYGWIN*)
    echo "Error: detected Windows shell (${HOST_OS}). Please run .\\scripts\\package-release.ps1 instead." >&2
    exit 1
    ;;
  *)
    echo "Error: unsupported host OS '${HOST_OS}' (expected Darwin or Linux)" >&2
    exit 1
    ;;
esac

if [ "${PROFILE}" != "release" ] && [ "${PROFILE}" != "debug" ]; then
  echo "Error: --profile must be 'release' or 'debug', got '${PROFILE}'" >&2
  exit 2
fi

if [ "${UNIVERSAL}" -eq 1 ]; then
  if [ "${PLATFORM}" != "macos" ]; then
    echo "Error: --universal is only supported on macOS" >&2
    exit 1
  fi
  if [ -n "${TARGET_TRIPLE}" ]; then
    echo "Error: --universal cannot be combined with --target" >&2
    exit 2
  fi
  if ! command -v lipo >/dev/null 2>&1; then
    echo "Error: 'lipo' not found in PATH (install Xcode Command Line Tools)" >&2
    exit 1
  fi
fi

if [ -z "${OUT_DIR}" ]; then
  OUT_DIR="${REPO_ROOT}/dist/AgDeck"
fi
if [ "${OUT_DIR}" != "/" ]; then
  OUT_DIR="${OUT_DIR%/}"
fi

if [ "${MAKE_ARCHIVE}" -eq 1 ] && [ -z "${ARCHIVE_PATH}" ]; then
  ARCHIVE_PATH="${OUT_DIR}.tar.gz"
fi

cargo_build_target() {
  local triple="$1"
  local args=(build --manifest-path "${REPO_ROOT}/Cargo.toml" --workspace)
  if [ "${PROFILE}" = "release" ]; then
    args+=(--release)
  else
    args+=(--bins)
  fi
  if [ -n "${triple}" ]; then
    args+=(--target "${triple}")
  fi
  cargo "${args[@]}"
}

target_bin_dir() {
  local triple="$1"
  if [ -n "${triple}" ]; then
    echo "${REPO_ROOT}/target/${triple}/${PROFILE}"
  else
    echo "${REPO_ROOT}/target/${PROFILE}"
  fi
}

ensure_rustup_target() {
  local triple="$1"
  if command -v rustup >/dev/null 2>&1; then
    if ! rustup target list --installed | grep -qx "${triple}"; then
      echo "Error: Rust target '${triple}' is not installed. Run: rustup target add ${triple}" >&2
      exit 1
    fi
  fi
}

copy_binary_atomic() {
  local src="$1"
  local dst="$2"
  local tmp="${dst}.tmp.$$"
  cp "${src}" "${tmp}"
  chmod 0755 "${tmp}"
  mv -f "${tmp}" "${dst}"
}

lipo_binary_atomic() {
  local arm_src="$1"
  local x64_src="$2"
  local dst="$3"
  local tmp="${dst}.tmp.$$"
  lipo -create "${arm_src}" "${x64_src}" -output "${tmp}"
  chmod 0755 "${tmp}"
  mv -f "${tmp}" "${dst}"
}

if [ "${SKIP_BUILD}" -eq 0 ]; then
  if [ "${UNIVERSAL}" -eq 1 ]; then
    ensure_rustup_target "aarch64-apple-darwin"
    ensure_rustup_target "x86_64-apple-darwin"
    echo "[1/3] Building macOS Universal (${PROFILE}) workspace (arm64 + x86_64)..."
    cargo_build_target "aarch64-apple-darwin"
    cargo_build_target "x86_64-apple-darwin"
  else
    if [ -n "${TARGET_TRIPLE}" ]; then
      ensure_rustup_target "${TARGET_TRIPLE}"
      echo "[1/3] Building ${PLATFORM} (${PROFILE}, target=${TARGET_TRIPLE}) workspace..."
    else
      echo "[1/3] Building ${PLATFORM} (${PROFILE}) workspace..."
    fi
    cargo_build_target "${TARGET_TRIPLE}"
  fi
else
  echo "[1/3] Skipping cargo build (--skip-build)..."
fi

BIN_DIR="${OUT_DIR}/bin"
DST_CLI="${OUT_DIR}/agdeck"
DST_TRAY="${BIN_DIR}/agdeck-tray"
DST_PATCHER="${BIN_DIR}/ag-patcher"

if [ "${UNIVERSAL}" -eq 1 ]; then
  ARM_DIR="$(target_bin_dir "aarch64-apple-darwin")"
  X64_DIR="$(target_bin_dir "x86_64-apple-darwin")"
  for req in "${ARM_DIR}/agdeck" "${ARM_DIR}/agdeck-tray" "${X64_DIR}/agdeck" "${X64_DIR}/agdeck-tray"; do
    if [ ! -f "${req}" ]; then
      echo "Error: missing binary '${req}' (run without --skip-build first)" >&2
      exit 1
    fi
  done
else
  SRC_DIR="$(target_bin_dir "${TARGET_TRIPLE}")"
  SRC_CLI="${SRC_DIR}/agdeck"
  SRC_TRAY="${SRC_DIR}/agdeck-tray"
  SRC_PATCHER="${SRC_DIR}/ag-patcher"
  for req in "${SRC_CLI}" "${SRC_TRAY}"; do
    if [ ! -f "${req}" ]; then
      echo "Error: missing binary '${req}' (run without --skip-build first)" >&2
      exit 1
    fi
  done
fi

# If a tray helper inside the destination folder is currently running, ask it to exit gracefully.
if [ -x "${DST_TRAY}" ] && command -v pgrep >/dev/null 2>&1; then
  REAL_DST_TRAY="$(cd "$(dirname "${DST_TRAY}")" && pwd -P)/$(basename "${DST_TRAY}")"
  if pgrep -f "${REAL_DST_TRAY}" >/dev/null 2>&1; then
    echo "[2/3] Gracefully stopping running tray helper in target dist folder..."
    if [ -x "${DST_CLI}" ]; then
      "${DST_CLI}" tray stop >/dev/null 2>&1 || true
      sleep 0.3 2>/dev/null || sleep 1
    fi
  fi
fi

echo "[2/3] Staging single-entry layout into ${OUT_DIR} ..."
mkdir -p "${OUT_DIR}" "${BIN_DIR}"

if [ "${PLATFORM}" = macos ]; then
  APP_DIR="${OUT_DIR}/AgDeck.app"
  mkdir -p "${APP_DIR}/Contents/MacOS"
  DST_CLI="${APP_DIR}/Contents/MacOS/agdeck"
  DST_TRAY="${APP_DIR}/Contents/MacOS/agdeck-tray"
fi

# Remove any legacy flat sibling binaries left over at top level of OUT_DIR.
for legacy in agdeck-tray ag-patcher; do
  if [ -e "${OUT_DIR}/${legacy}" ]; then
    rm -f "${OUT_DIR}/${legacy}"
  fi
done

if [ "${UNIVERSAL}" -eq 1 ]; then
  lipo_binary_atomic "${ARM_DIR}/agdeck" "${X64_DIR}/agdeck" "${DST_CLI}"
  lipo_binary_atomic "${ARM_DIR}/agdeck-tray" "${X64_DIR}/agdeck-tray" "${DST_TRAY}"
  if [ -f "${ARM_DIR}/ag-patcher" ] && [ -f "${X64_DIR}/ag-patcher" ]; then
    lipo_binary_atomic "${ARM_DIR}/ag-patcher" "${X64_DIR}/ag-patcher" "${DST_PATCHER}"
  fi
else
  copy_binary_atomic "${SRC_CLI}" "${DST_CLI}"
  copy_binary_atomic "${SRC_TRAY}" "${DST_TRAY}"
  if [ -f "${SRC_PATCHER}" ]; then
    copy_binary_atomic "${SRC_PATCHER}" "${DST_PATCHER}"
  fi
fi

if [ "${PLATFORM}" = macos ]; then
  APP_VERSION="$(awk -F '"' '/^\[workspace.package\]/{pkg=1} pkg && /^version = /{print $2; exit}' "${REPO_ROOT}/Cargo.toml")"
  test -n "${APP_VERSION}"
  cat > "${APP_DIR}/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleIdentifier</key><string>com.zyphrzero.agdeck</string>
  <key>CFBundleName</key><string>AgDeck</string>
  <key>CFBundleExecutable</key><string>agdeck-tray</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>${APP_VERSION}</string>
  <key>CFBundleVersion</key><string>${APP_VERSION}</string>
  <key>LSUIElement</key><true/>
  <key>NSAppleEventsUsageDescription</key>
  <string>AgDeck uses Terminal to open or focus its console when you request it.</string>
</dict>
</plist>
EOF
  plutil -lint "${APP_DIR}/Contents/Info.plist"
  codesign --force --sign - "${DST_CLI}"
  codesign --force --sign - "${APP_DIR}"
  codesign --verify --deep --strict "${APP_DIR}"
  ln -sfn AgDeck.app/Contents/MacOS/agdeck "${OUT_DIR}/agdeck"
  ln -sfn ../AgDeck.app/Contents/MacOS/agdeck-tray "${BIN_DIR}/agdeck-tray"
fi

if [ "${INCLUDE_DOCS}" -eq 1 ]; then
  for doc in LICENSE README.md README_EN.md; do
    if [ -f "${REPO_ROOT}/${doc}" ]; then
      cp "${REPO_ROOT}/${doc}" "${OUT_DIR}/${doc}"
    fi
  done
fi

if [ "${MAKE_ARCHIVE}" -eq 1 ]; then
  ARCHIVE_PARENT="$(cd "$(dirname "${OUT_DIR}")" && pwd -P)"
  ARCHIVE_BASE="$(basename "${OUT_DIR}")"
  mkdir -p "$(dirname "${ARCHIVE_PATH}")"
  # Disable macOS AppleDouble (._*) metadata files inside release tarballs.
  COPYFILE_DISABLE=1 tar -czf "${ARCHIVE_PATH}" -C "${ARCHIVE_PARENT}" "${ARCHIVE_BASE}"
fi

echo "[3/3] Done! Single-entry package ready:"
if [ "${PLATFORM}" = macos ]; then
  echo "  App    : ${APP_DIR}"
fi
echo "  Entry  : ${OUT_DIR}/agdeck"
echo "  Helper : ${DST_TRAY}"
if [ -f "${DST_PATCHER}" ]; then
  echo "  Patcher: ${DST_PATCHER}"
fi
if [ "${MAKE_ARCHIVE}" -eq 1 ]; then
  echo "  Archive: ${ARCHIVE_PATH}"
fi
