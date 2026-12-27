#!/usr/bin/env bash
set -euo pipefail

# Build, bundle, code-sign, and optionally install/package Xbox Proxy.app for macOS.
#
# Usage:
#   ./macos/build_app.sh [--sign auto|adhoc|<identity>] [--install] [--dmg] [--no-python]
#
# Environment overrides:
#   CODESIGN_IDENTITY   Explicit signing identity (overrides --sign)
#   STANDALONE_PYTHON   Path to relocatable python-build-standalone root (auto-detected via uv)

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

SIGN_MODE="${CODESIGN_IDENTITY:-auto}"
DO_INSTALL=0
DO_DMG=0
BUNDLE_PYTHON=1

while [[ $# -gt 0 ]]; do
  case "$1" in
    --sign)
      SIGN_MODE="${2:-auto}"
      shift 2
      ;;
    --install)
      DO_INSTALL=1
      shift
      ;;
    --dmg)
      DO_DMG=1
      shift
      ;;
    --no-python)
      BUNDLE_PYTHON=0
      shift
      ;;
    -h|--help)
      sed -n '3,12p' "$0"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

ARCH="$(uname -m)"
VERSION="$(python3 -c 'import re, pathlib; m=re.search(r"__version__\s*=\s*\"([^\"]+)\"", pathlib.Path("'"${ROOT}/xbox_proxy/__init__.py"'").read_text()); print(m.group(1) if m else "1.0.0")')"

APP_NAME="Xbox Proxy"
APP_BUNDLE="${ROOT}/dist/${APP_NAME}.app"
CONTENTS="${APP_BUNDLE}/Contents"
MACOS_DIR="${CONTENTS}/MacOS"
RES_DIR="${CONTENTS}/Resources"
BACKEND_DIR="${RES_DIR}/backend"
ICON_SRC="${SCRIPT_DIR}/Resources/AppIconSource.png"
ICON_ICNS="${SCRIPT_DIR}/Resources/AppIcon.icns"

echo "==> Building ${APP_NAME}.app v${VERSION} (${ARCH})"

# 1) Build AppIcon.icns from AppIconSource.png if needed
if [[ -f "${ICON_SRC}" ]] && { [[ ! -f "${ICON_ICNS}" ]] || [[ "${ICON_SRC}" -nt "${ICON_ICNS}" ]] || [[ "${SCRIPT_DIR}/make_icon.swift" -nt "${ICON_ICNS}" ]]; }; then
  echo "==> Generating macOS squircle AppIcon.icns"
  swift "${SCRIPT_DIR}/make_icon.swift" "${ICON_SRC}" "${ICON_ICNS}"
fi

# 2) Clean & create .app bundle layout
rm -rf "${APP_BUNDLE}"
mkdir -p "${MACOS_DIR}" "${RES_DIR}" "${BACKEND_DIR}/bin"

# 3) Compile native Swift macOS app wrapper using Xcode toolchain
echo "==> Compiling Swift native wrapper (target: ${ARCH}-apple-macosx13.0)"
swiftc \
  -O \
  -swift-version 5 \
  -parse-as-library \
  -target "${ARCH}-apple-macosx13.0" \
  -framework Cocoa \
  -framework WebKit \
  "${SCRIPT_DIR}/XboxProxyApp/main.swift" \
  -o "${MACOS_DIR}/XboxProxy"

# 4) Stamp Info.plist & copy icon
sed "s/__VERSION__/${VERSION}/g" "${SCRIPT_DIR}/Info.plist" > "${CONTENTS}/Info.plist"
if [[ -f "${ICON_ICNS}" ]]; then
  cp "${ICON_ICNS}" "${RES_DIR}/AppIcon.icns"
fi

# 5) Copy sanitized xbox_proxy backend package (no caches, no local data/)
rsync -a \
  --exclude='__pycache__' \
  --exclude='*.pyc' \
  --exclude='.DS_Store' \
  "${ROOT}/xbox_proxy" \
  "${BACKEND_DIR}/"

cat > "${BACKEND_DIR}/bin/xbox-proxy" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BACKEND_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
RES_ROOT="$(cd "${BACKEND_ROOT}/.." && pwd)"
export PYTHONPATH="${BACKEND_ROOT}${PYTHONPATH:+:${PYTHONPATH}}"
export PYTHONDONTWRITEBYTECODE=1
if [[ -n "${PYTHON:-}" ]]; then
  PY_BIN="${PYTHON}"
elif [[ -x "${RES_ROOT}/python/bin/python3" ]]; then
  PY_BIN="${RES_ROOT}/python/bin/python3"
else
  PY_BIN="python3"
fi
exec "${PY_BIN}" -B -m xbox_proxy "$@"
EOF
chmod 755 "${BACKEND_DIR}/bin/xbox-proxy"

# 6) Bundle relocatable standalone Python runtime + aiohttp/PyYAML (zero personal paths)
if [[ "${BUNDLE_PYTHON}" -eq 1 ]]; then
  PY_SRC="${STANDALONE_PYTHON:-}"
  if [[ -z "${PY_SRC}" ]] && command -v uv >/dev/null 2>&1; then
    PY_EXE="$(uv python find --managed-python 3.12 2>/dev/null || true)"
    if [[ -z "${PY_EXE}" ]]; then
      echo "==> Downloading relocatable standalone Python 3.12 via uv"
      uv python install 3.12
      PY_EXE="$(uv python find --managed-python 3.12)"
    fi
    PY_SRC="$(cd "$(dirname "${PY_EXE}")/.." && pwd)"
  fi

  if [[ -n "${PY_SRC}" && -d "${PY_SRC}" ]]; then
    echo "==> Bundling relocatable standalone Python from ${PY_SRC}"
    PY_DST="${RES_DIR}/python"
    cp -R "${PY_SRC}" "${PY_DST}"
    chmod -R u+w "${PY_DST}"

    # Prune large stdlib modules & dev headers not needed at runtime
    rm -rf \
      "${PY_DST}/include" \
      "${PY_DST}/share" \
      "${PY_DST}/lib/pkgconfig" \
      "${PY_DST}/lib/tcl"* \
      "${PY_DST}/lib/tk"* \
      "${PY_DST}/lib/itcl"* \
      "${PY_DST}/lib/tdbc"* \
      "${PY_DST}/lib/thread"* \
      "${PY_DST}/lib/libtcl"* \
      "${PY_DST}/lib/libtk"* \
      "${PY_DST}/lib/python"*/test \
      "${PY_DST}/lib/python"*/idlelib \
      "${PY_DST}/lib/python"*/tkinter \
      "${PY_DST}/lib/python"*/turtledemo \
      "${PY_DST}/lib/python"*/ensurepip \
      "${PY_DST}/lib/python"*/lib2to3 \
      "${PY_DST}/lib/python"*/config-* \
      "${PY_DST}/bin/idle"* \
      "${PY_DST}/bin/pydoc"* \
      "${PY_DST}/bin/python"*-config \
      "${PY_DST}/bin/2to3"* || true

    rm -f "${PY_DST}/lib/python"*/EXTERNALLY-MANAGED || true

    echo "==> Installing runtime dependencies (aiohttp, PyYAML) into bundled Python"
    if command -v uv >/dev/null 2>&1; then
      uv pip install --break-system-packages --python "${PY_DST}/bin/python3" --no-cache -r "${ROOT}/requirements.txt"
    else
      "${PY_DST}/bin/python3" -m pip install --break-system-packages --no-cache-dir -r "${ROOT}/requirements.txt"
    fi

    # Strip caches and build metadata that could embed local host paths
    find "${PY_DST}" -name "__pycache__" -type d -prune -exec rm -rf {} +
    find "${PY_DST}" -name "*.pyc" -delete
    find "${PY_DST}" -name "direct_url.json" -delete
    find "${PY_DST}" -name "RECORD" -delete

    # Verify bundled Python runs cleanly with zero host PYTHONPATH and zero .pyc writes
    env -i PATH="/usr/bin:/bin" PYTHONPATH="${BACKEND_DIR}" PYTHONDONTWRITEBYTECODE=1 \
      "${PY_DST}/bin/python3" -B -c "import aiohttp, yaml, xbox_proxy; print('Bundled runtime OK:', xbox_proxy.__version__)"
  else
    echo "Warning: standalone Python not found; app will fall back to system/Homebrew python3" >&2
  fi
fi

# 7) Resolve code-signing identity (never hardcoded in repo)
SIGN_ID="-"
if [[ "${SIGN_MODE}" == "adhoc" || "${SIGN_MODE}" == "-" ]]; then
  SIGN_ID="-"
elif [[ "${SIGN_MODE}" == "auto" ]]; then
  DETECTED_ID="$(security find-identity -v -p codesigning 2>/dev/null | awk -F'"' '/Developer ID Application:/{print $2; exit}')"
  if [[ -z "${DETECTED_ID}" ]]; then
    DETECTED_ID="$(security find-identity -v -p codesigning 2>/dev/null | awk -F'"' '/Apple Development:/{print $2; exit}')"
  fi
  if [[ -n "${DETECTED_ID}" ]]; then
    SIGN_ID="${DETECTED_ID}"
  else
    echo "Notice: No Xcode signing certificate found in keychain; using ad-hoc signing (-)."
    SIGN_ID="-"
  fi
else
  SIGN_ID="${SIGN_MODE}"
fi

echo "==> Signing Mach-O binaries inside bundle (mode: $([[ "${SIGN_ID}" == "-" ]] && echo "ad-hoc" || echo "Xcode certificate"))"
# Sign all nested Mach-O libraries and executables inside-out first
while IFS= read -r -d '' bin_file; do
  if file -b "${bin_file}" | grep -q "Mach-O"; then
    codesign --force --sign "${SIGN_ID}" "${bin_file}" >/dev/null 2>&1 || codesign --force --sign "${SIGN_ID}" "${bin_file}"
  fi
done < <(find "${RES_DIR}" -type f \( -name "*.dylib" -o -name "*.so" -o -perm -111 \) -print0)

# Sign main executable and outer .app bundle
codesign --force --sign "${SIGN_ID}" "${MACOS_DIR}/XboxProxy"
codesign --force --sign "${SIGN_ID}" "${APP_BUNDLE}"

echo "==> Verifying code signature"
codesign --verify --deep --strict --verbose=2 "${APP_BUNDLE}"

# 8) Optional install to /Applications
if [[ "${DO_INSTALL}" -eq 1 ]]; then
  echo "==> Installing to /Applications/${APP_NAME}.app"
  rm -rf "/Applications/${APP_NAME}.app"
  ditto "${APP_BUNDLE}" "/Applications/${APP_NAME}.app"
  codesign --verify --deep --strict "/Applications/${APP_NAME}.app"
  echo "==> Installed /Applications/${APP_NAME}.app"
fi

# 9) Optional DMG packaging for GitHub Releases
if [[ "${DO_DMG}" -eq 1 ]]; then
  DMG_NAME="XboxProxy-v${VERSION}-${ARCH}.dmg"
  DMG_PATH="${ROOT}/dist/${DMG_NAME}"
  DMG_STAGE="${ROOT}/dist/.dmg-stage"
  rm -rf "${DMG_STAGE}" "${DMG_PATH}" "${DMG_PATH}.sha256"
  mkdir -p "${DMG_STAGE}"
  ditto "${APP_BUNDLE}" "${DMG_STAGE}/${APP_NAME}.app"
  ln -s /Applications "${DMG_STAGE}/Applications"
  echo "==> Packaging ${DMG_PATH}"
  hdiutil create \
    -volname "${APP_NAME} v${VERSION}" \
    -srcfolder "${DMG_STAGE}" \
    -ov \
    -format UDZO \
    "${DMG_PATH}" >/dev/null
  rm -rf "${DMG_STAGE}"
  (cd "${ROOT}/dist" && shasum -a 256 "${DMG_NAME}" > "${DMG_NAME}.sha256")
  echo "==> Created ${DMG_PATH} ($(du -h "${DMG_PATH}" | awk '{print $1}'))"
fi

echo "==> Done: ${APP_BUNDLE}"
