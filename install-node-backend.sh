#!/usr/bin/env bash
# Install zhexuexi node-backend agent 0.1.22 on a landing (node) machine.
# Installs the agent + the pinned Xray-core v26.11.9 (mirrored in the
# agent Release, SHA-256 verified) + sing-box 1.14.4
# (self-built with V2Ray API, slice 11); the agent supervises Xray and
# sing-box and renders their configs from the panel.
#
# Usage:
#   install-node-backend.sh --panel https://example.com:11111 \
#       --token join_<32 hex> --node-id 1 [--insecure]
#   PANEL_URL=... JOIN_TOKEN=... NODE_ID=... install-node-backend.sh
#   DRY_RUN=1 install-node-backend.sh --panel ... --token ... --node-id ...
#       dry run: only prints what would be done, changes nothing.
#
# Steps: 0. prerequisite check (package manager + curl/unzip/tar/systemd,
#    auto-install what is missing) -> detect arch -> download release
# binary (fallback: build from source) -> download Xray-core v26.11.9 ->
# download sing-box 1.14.4 -> install binaries + systemd unit ->
# daemon-reload + enable -> join the panel -> start the service ->
# self-check.
set -euo pipefail

VERSION="0.1.22"
XRAY_VERSION="26.11.9"
SINGBOX_VERSION="1.14.4"
REPO="nbbk/zhexuexi-node-backend"
BIN_NAME="node-backend"
BIN_PATH="/usr/local/bin/node-backend"
XRAY_PATH="/usr/local/bin/xray"
SINGBOX_PATH="/usr/local/bin/sing-box"
UNIT_PATH="/etc/systemd/system/node-backend.service"
CONFIG_DIR="/etc/node-backend"
STATE_DIR="/var/lib/node-backend"

PANEL_URL="${PANEL_URL:-}"
JOIN_TOKEN="${JOIN_TOKEN:-}"
NODE_ID="${NODE_ID:-}"
INSECURE="${INSECURE:-0}"
DRY_RUN="${DRY_RUN:-0}"

usage() {
  echo "Usage: $0 --panel <url> --token <join_token> --node-id <id> [--insecure]"
  echo "  or set PANEL_URL / JOIN_TOKEN / NODE_ID environment variables."
  exit 2
}

while [ $# -gt 0 ]; do
  case "$1" in
    --panel)    PANEL_URL="$2"; shift 2 ;;
    --token)    JOIN_TOKEN="$2"; shift 2 ;;
    --node-id)  NODE_ID="$2"; shift 2 ;;
    --insecure) INSECURE=1; shift ;;
    -h|--help)  usage ;;
    *) echo "unknown argument: $1" >&2; usage ;;
  esac
done

[ -n "$PANEL_URL" ] && [ -n "$JOIN_TOKEN" ] && [ -n "$NODE_ID" ] || usage

# Architecture: x86_64 -> amd64, aarch64/arm64 -> arm64.
ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64)  GOARCH="amd64" ;;
  aarch64|arm64) GOARCH="arm64" ;;
  *) echo "unsupported architecture: $ARCH" >&2; exit 1 ;;
esac

RELEASE_URL="https://github.com/${REPO}/releases/download/v${VERSION}/${BIN_NAME}-${GOARCH}"
GO_VERSION="1.22.2"
# Xray-core release asset per arch (pinned v26.11.9, build plan §2).
# The upstream zip is mirrored verbatim in the agent v${VERSION} Release
# (same pattern as sing-box below), so installs never depend on the
# upstream repository staying available. XRAY_SHA256 is the pinned
# SHA-256 of the mirrored zip; the download is verified against it
# before anything is installed.
case "$GOARCH" in
  amd64) XRAY_ASSET="Xray-linux-64.zip"; XRAY_SHA256="b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82" ;;
  arm64) XRAY_ASSET="Xray-linux-arm64-v8a.zip"; XRAY_SHA256="64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be" ;;
esac
XRAY_URL="https://github.com/${REPO}/releases/download/v${VERSION}/${XRAY_ASSET}"
# sing-box asset: self-built 1.14.4 with V2Ray API (build plan §9.4),
# shipped with the agent v${VERSION} Release, not the upstream release.
SINGBOX_ASSET="sing-box-${SINGBOX_VERSION}-with-v2ray-api-${GOARCH}"
SINGBOX_URL="https://github.com/${REPO}/releases/download/v${VERSION}/${SINGBOX_ASSET}"

run() {
  # run <description> <command...>: in dry-run mode print, else execute.
  local desc="$1"; shift
  if [ "$DRY_RUN" = "1" ]; then
    echo "[dry-run] $desc: $*"
  else
    echo "==> $desc"
    "$@"
  fi
}

# Version helpers. Never pipe a live "<binary> version" into head/grep:
# head -1 / grep -q exit early and the producer then dies with SIGPIPE
# (exit 141), which under "set -o pipefail" aborts the installer even
# though the install succeeded. Capture the whole output first, then
# work on the variable (no live pipe, no race).
#   version_first_line <path> : print the first line of "<path> version".
#   version_contains <path> <needle> : true if "<path> version" contains needle.
version_first_line() {
  local out
  out="$("$1" version 2>/dev/null)" || return 1
  printf '%s\n' "${out%%$'\n'*}"
}
version_contains() {
  local out
  out="$("$1" version 2>/dev/null)" || return 1
  case "$out" in *"$2"*) return 0 ;; *) return 1 ;; esac
}

# sha256_of <file>: print the file's SHA-256 (lowercase hex) using
# whatever the system already has — sha256sum (coreutils, present on
# effectively every mainstream distro), else shasum, else openssl.
# No extra dependency is installed for this. Returns 1 when none of
# the three is available.
sha256_of() {
  local out
  if command -v sha256sum >/dev/null 2>&1; then
    out="$(sha256sum "$1")" || return 1
  elif command -v shasum >/dev/null 2>&1; then
    out="$(shasum -a 256 "$1")" || return 1
  elif command -v openssl >/dev/null 2>&1; then
    out="$(openssl dgst -sha256 -r "$1")" || return 1
  else
    return 1
  fi
  printf '%s\n' "${out%% *}"
}

if [ "$DRY_RUN" != "1" ] && [ "$(id -u)" -ne 0 ]; then
  echo "must run as root (or set DRY_RUN=1 for a dry run)" >&2
  exit 1
fi

echo "node-backend ${VERSION} installer"
echo "  panel: ${PANEL_URL}"
echo "  node:  ${NODE_ID}"
echo "  arch:  ${GOARCH}"
[ "$DRY_RUN" = "1" ] && echo "  mode:  DRY RUN (nothing will be changed)"

# 0. Prerequisite check (before any download or install; nothing above
#    this point creates files or network traffic). Detect the package
#    manager first (apt-get / dnf / yum / apk, first found wins), then
#    check curl, unzip, tar and systemd. Missing tools (systemd excepted)
#    are auto-installed; if that is impossible, stop here (exit 1) without
#    changing anything and print what is missing plus the install command
#    for each item. systemd cannot be installed into place, so a missing
#    systemd stops the install with an explanation instead.
#    git is only needed by the source-build fallback in step 1, so it is
#    checked there, not here.
PKG_MGR=""
for pm in apt-get dnf yum apk; do
  if command -v "$pm" >/dev/null 2>&1; then PKG_MGR="$pm"; break; fi
done

# install_pkg <package>: install one package with the detected manager.
install_pkg() {
  case "$PKG_MGR" in
    apt-get) apt-get install -y "$1" ;;
    dnf|yum) "$PKG_MGR" install -y "$1" ;;
    apk)     apk add "$1" ;;
    *)       return 1 ;;
  esac
}

# install_cmd <package>: the copy-pasteable command to install one package.
install_cmd() {
  case "$PKG_MGR" in
    apt-get) echo "apt-get update && apt-get install -y $1" ;;
    dnf)     echo "dnf install -y $1" ;;
    yum)     echo "yum install -y $1" ;;
    apk)     echo "apk add $1" ;;
    *)       echo "(no package manager detected: install $1 with your system's own package manager)" ;;
  esac
}

# systemd check: systemctl must exist and PID 1 must be systemd.
PID1="$(ps -p 1 -o comm= 2>/dev/null | tr -d '[:space:]')"
[ -z "$PID1" ] && [ -d /run/systemd/system ] && PID1="systemd"
SYSTEMD_OK=0
if command -v systemctl >/dev/null 2>&1 && [ "$PID1" = "systemd" ]; then
  SYSTEMD_OK=1
fi

if [ "$DRY_RUN" = "1" ]; then
  echo "[dry-run] prerequisite check: curl, unzip, tar, systemd (systemctl + PID 1 is systemd)"
  echo "[dry-run] prerequisite check: port hopping needs nft or iptables (at least one)"
  echo "[dry-run] package manager detected: ${PKG_MGR:-none (apt-get/dnf/yum/apk not found)}"
  echo "[dry-run] systemd: $([ "$SYSTEMD_OK" = "1" ] && echo "present" || echo "MISSING (install would stop: this installer needs a system running systemd)")"
  if command -v nft >/dev/null 2>&1 || command -v iptables >/dev/null 2>&1; then
    echo "[dry-run] prerequisite check: firewall tool present ($(command -v nft >/dev/null 2>&1 && echo nft || echo iptables))"
  elif [ -n "$PKG_MGR" ]; then
    echo "[dry-run] prerequisite check: nft/iptables missing, would auto-install nftables with: $(install_cmd "nftables")"
  else
    echo "[dry-run] prerequisite check: nft/iptables missing, no package manager detected (install would stop and print the install commands)"
  fi
  for tool in curl unzip tar; do
    if command -v "$tool" >/dev/null 2>&1; then
      echo "[dry-run] prerequisite check: $tool present"
    elif [ -n "$PKG_MGR" ]; then
      echo "[dry-run] prerequisite check: $tool missing, would auto-install with: $(install_cmd "$tool")"
    else
      echo "[dry-run] prerequisite check: $tool missing, no package manager detected (install would stop and print the install commands)"
    fi
  done
else
  if [ "$SYSTEMD_OK" != "1" ]; then
    echo "ERROR: systemd is required but not present on this system." >&2
    echo "This installer needs a system running systemd (systemctl + PID 1 is systemd);" >&2
    echo "there is no supported non-systemd setup, so the install stops here." >&2
    echo "Please use a system with systemd and re-run the installer." >&2
    exit 1
  fi
  echo "package manager: ${PKG_MGR:-none detected}"
  MISSING=""
  for tool in curl unzip tar; do
    if ! command -v "$tool" >/dev/null 2>&1; then
      MISSING="${MISSING:+$MISSING }$tool"
    fi
  done
  if [ -n "$MISSING" ]; then
    # apt needs one index refresh before installing anything.
    [ "$PKG_MGR" = "apt-get" ] && apt-get update || true
    STILL_MISSING=""
    for tool in $MISSING; do
      echo "prerequisite missing: $tool — trying to install it automatically"
      if install_pkg "$tool" && command -v "$tool" >/dev/null 2>&1; then
        echo "installed $tool, continuing"
      else
        STILL_MISSING="${STILL_MISSING:+$STILL_MISSING }$tool"
      fi
    done
    if [ -n "$STILL_MISSING" ]; then
      echo "ERROR: could not install the missing prerequisites, stopping before changing anything." >&2
      echo "Missing: $STILL_MISSING" >&2
      echo "Install them with your package manager, then re-run the installer:" >&2
      for tool in $STILL_MISSING; do
        echo "  $(install_cmd "$tool")" >&2
      done
      [ -z "$PKG_MGR" ] && echo "No package manager (apt-get/dnf/yum/apk) was detected on this system; use your own package manager to install the tools above." >&2
      exit 1
    fi
  fi
  echo "prerequisites OK: curl, unzip, tar, systemd"
  # Port hopping (agent 0.1.16, goal-9 item ②) needs nft or
  # iptables to build the DNAT rules. At least one must be
  # present; missing both is a hard stop like the other
  # prerequisites (the agent still serves 443 without them, but
  # the install confirms the tools up front instead of failing
  # silently on the first config that carries hop_ports).
  if ! command -v nft >/dev/null 2>&1 && ! command -v iptables >/dev/null 2>&1; then
    echo "prerequisite missing: nft/iptables — trying to install nftables automatically"
    if install_pkg "nftables" && command -v nft >/dev/null 2>&1; then
      echo "installed nftables, continuing"
    elif install_pkg "iptables" && command -v iptables >/dev/null 2>&1; then
      echo "installed iptables, continuing"
    else
      echo "ERROR: could not install a firewall tool (nft or iptables), stopping before changing anything." >&2
      echo "Install one of them with your package manager, then re-run the installer:" >&2
      echo "  $(install_cmd "nftables")" >&2
      echo "  $(install_cmd "iptables")" >&2
      [ -z "$PKG_MGR" ] && echo "No package manager (apt-get/dnf/yum/apk) was detected on this system; use your own package manager to install the tools above." >&2
      exit 1
    fi
  fi
  echo "firewall tool OK: $(command -v nft >/dev/null 2>&1 && echo nft || echo iptables)"
fi

# 1. Obtain the binary: prefer the GitHub Release, fall back to building
#    from source if the download fails.
TMP_BIN="$(mktemp)"
trap 'rm -f "$TMP_BIN"' EXIT
if [ "$DRY_RUN" = "1" ]; then
  echo "[dry-run] download ${RELEASE_URL} -> ${BIN_PATH}"
  echo "[dry-run] (download fails -> fallback: git clone ${REPO}, build with Go ${GO_VERSION})"
else
  echo "==> downloading ${RELEASE_URL}"
  if curl -fsSL -o "$TMP_BIN" "$RELEASE_URL"; then
    chmod 755 "$TMP_BIN"
  else
    echo "release download failed; falling back to building from source"
    if ! command -v git >/dev/null 2>&1; then
      echo "ERROR: release download failed and git is not installed, so the source-build fallback cannot run." >&2
      echo "Install git (e.g. apt-get install -y git) and re-run the installer," >&2
      echo "or check network access to github.com and re-run." >&2
      exit 1
    fi
    SRC_DIR="$(mktemp -d)"
    trap 'rm -f "$TMP_BIN"; rm -rf "$SRC_DIR"' EXIT
    git clone "https://github.com/${REPO}" "$SRC_DIR"
    if ! command -v go >/dev/null 2>&1; then
      echo "Go not found; installing Go ${GO_VERSION} to /usr/local/go"
      curl -fsSL -o /tmp/go.tar.gz "https://go.dev/dl/go${GO_VERSION}.linux-${GOARCH}.tar.gz"
      tar -C /usr/local -xzf /tmp/go.tar.gz
      rm -f /tmp/go.tar.gz
      export PATH="/usr/local/go/bin:$PATH"
    fi
    (cd "$SRC_DIR" && CGO_ENABLED=0 go build -trimpath -o "$TMP_BIN" ./cmd/node-backend)
    chmod 755 "$TMP_BIN"
  fi
  install -m 755 "$TMP_BIN" "$BIN_PATH"
fi

# 1b. Download Xray-core v${XRAY_VERSION} (pinned, build plan §2) from
# the agent Release mirror and verify its SHA-256 before installing.
# Skip when the installed binary already reports this version. A
# failed download or a checksum mismatch stops the install with an
# explicit error; nothing unverified is ever installed.
if [ "$DRY_RUN" = "1" ]; then
  echo "[dry-run] download Xray-core v${XRAY_VERSION} (${XRAY_ASSET}) from ${XRAY_URL} -> ${XRAY_PATH}"
  echo "[dry-run] verify Xray-core SHA-256 (${XRAY_SHA256}) before installing"
else
  if [ -x "$XRAY_PATH" ] && version_contains "$XRAY_PATH" "Xray ${XRAY_VERSION}"; then
    echo "Xray-core v${XRAY_VERSION} already installed, skipping"
  else
    echo "==> downloading Xray-core v${XRAY_VERSION} (${XRAY_ASSET})"
    TMP_XRAY="$(mktemp -d)"
    if ! curl -fsSL -o "${TMP_XRAY}/xray.zip" "$XRAY_URL"; then
      echo "ERROR: Xray-core download failed (${XRAY_URL})." >&2
      echo "Check network access to github.com and re-run the installer;" >&2
      echo "Xray-core was NOT installed." >&2
      rm -rf "$TMP_XRAY"
      exit 1
    fi
    if ! ACTUAL_SHA256="$(sha256_of "${TMP_XRAY}/xray.zip")"; then
      echo "ERROR: cannot verify the Xray-core download: none of sha256sum / shasum / openssl is available." >&2
      echo "Install coreutils (e.g. apt-get install -y coreutils) and re-run the installer;" >&2
      echo "Xray-core was NOT installed." >&2
      rm -rf "$TMP_XRAY"
      exit 1
    fi
    if [ "$ACTUAL_SHA256" != "$XRAY_SHA256" ]; then
      echo "ERROR: Xray-core SHA-256 mismatch, refusing to install." >&2
      echo "  expected: ${XRAY_SHA256}" >&2
      echo "  actual:   ${ACTUAL_SHA256}" >&2
      echo "The download is corrupted or was tampered with; re-run the installer." >&2
      rm -rf "$TMP_XRAY"
      exit 1
    fi
    echo "Xray-core SHA-256 verified: ${ACTUAL_SHA256}"
    (cd "$TMP_XRAY" && unzip -o -q xray.zip xray)
    install -m 755 "${TMP_XRAY}/xray" "$XRAY_PATH"
    rm -rf "$TMP_XRAY"
    echo "Xray-core installed: $(version_first_line "$XRAY_PATH")"
  fi
fi

# 1c. Download sing-box v${SINGBOX_VERSION} (self-built with V2Ray API,
#     shipped with the agent Release; build plan §9.4). Same pattern as
#     Xray above: skip when the installed binary already reports this
#     version, otherwise download the asset straight to ${SINGBOX_PATH}.
if [ "$DRY_RUN" = "1" ]; then
  echo "[dry-run] download sing-box v${SINGBOX_VERSION} (${SINGBOX_ASSET}) from ${SINGBOX_URL} -> ${SINGBOX_PATH}"
else
  if [ -x "$SINGBOX_PATH" ] && version_contains "$SINGBOX_PATH" "${SINGBOX_VERSION}"; then
    echo "sing-box v${SINGBOX_VERSION} already installed, skipping"
  else
    echo "==> downloading sing-box v${SINGBOX_VERSION} (${SINGBOX_ASSET})"
    TMP_SINGBOX="$(mktemp)"
    if ! curl -fsSL -o "$TMP_SINGBOX" "$SINGBOX_URL"; then
      echo "ERROR: sing-box download failed (${SINGBOX_URL})." >&2
      echo "Check network access to github.com and re-run the installer;" >&2
      echo "sing-box was NOT installed." >&2
      rm -f "$TMP_SINGBOX"
      exit 1
    fi
    chmod 755 "$TMP_SINGBOX"
    install -m 755 "$TMP_SINGBOX" "$SINGBOX_PATH"
    rm -f "$TMP_SINGBOX"
    version_contains "$SINGBOX_PATH" "${SINGBOX_VERSION}" || {
      echo "ERROR: sing-box version check failed after install (expected ${SINGBOX_VERSION})" >&2
      exit 1
    }
    echo "sing-box installed: $(version_first_line "$SINGBOX_PATH")"
  fi
fi

# 2. Install the systemd unit. Prefer the copy shipped next to this
#    script; otherwise write the embedded copy.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-.}")" && pwd)"
if [ "$DRY_RUN" = "1" ]; then
  echo "[dry-run] install systemd unit -> ${UNIT_PATH}"
  echo "[dry-run] mkdir -p ${CONFIG_DIR} ${STATE_DIR}"
  echo "[dry-run] systemctl daemon-reload && systemctl enable node-backend"
elif [ -f "${SCRIPT_DIR}/node-backend.service" ]; then
  install -m 644 "${SCRIPT_DIR}/node-backend.service" "$UNIT_PATH"
else
  cat > "$UNIT_PATH" <<'EOF'
[Unit]
Description=zhexuexi node backend agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/node-backend run
Restart=on-failure
RestartSec=10s

[Install]
WantedBy=multi-user.target
EOF
  chmod 644 "$UNIT_PATH"
fi
run "create directories" mkdir -p "$CONFIG_DIR" "$STATE_DIR"
run "systemd daemon-reload" systemctl daemon-reload
run "enable service" systemctl enable node-backend

# 3. Join the panel: exchange the token for a client certificate.
JOIN_ARGS=(join --panel "$PANEL_URL" --token "$JOIN_TOKEN" --node-id "$NODE_ID" --config-dir "$CONFIG_DIR")
[ "$INSECURE" = "1" ] && JOIN_ARGS+=(--insecure)
if [ "$DRY_RUN" = "1" ]; then
  echo "[dry-run] join panel: node-backend ${JOIN_ARGS[*]//${JOIN_TOKEN}/<token>}"
else
  echo "==> joining panel (node ${NODE_ID})"
  if ! "$BIN_PATH" "${JOIN_ARGS[@]}"; then
    echo "ERROR: join failed — the agent is installed but NOT joined." >&2
    echo "Check the panel URL, node id and join token, then run:" >&2
    echo "  ${BIN_PATH} join --panel ${PANEL_URL} --token <token> --node-id ${NODE_ID}" >&2
    echo "The service has NOT been started." >&2
    exit 1
  fi
  echo "join succeeded"
fi

# 4. Start the service and self-check.
run "start service" systemctl start node-backend
run "self-check: version" "$BIN_PATH" version
run "self-check: service state" systemctl is-active node-backend
if [ "$DRY_RUN" = "1" ]; then
  echo "[dry-run] self-check: sing-box version is ${SINGBOX_VERSION}"
  echo "[dry-run] self-check: xray version is ${XRAY_VERSION}"
else
  echo "==> self-check: sing-box version"
  version_first_line "$SINGBOX_PATH"
  version_contains "$SINGBOX_PATH" "${SINGBOX_VERSION}" || {
    echo "ERROR: sing-box is not version ${SINGBOX_VERSION}" >&2
    exit 1
  }
  echo "==> self-check: xray version"
  version_first_line "$XRAY_PATH"
  version_contains "$XRAY_PATH" "Xray ${XRAY_VERSION}" || {
    echo "ERROR: xray is not version ${XRAY_VERSION}" >&2
    exit 1
  }
fi

echo "done: node-backend ${VERSION} installed and running"
