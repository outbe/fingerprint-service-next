#!/usr/bin/env bash
# Fingerprint Service CVM boot helper (runs as root via fp-vm-boot.service).
#
# 1. Verifies the unmeasured /opt/fp data mount and required files.
# 2. Enforces ownership and permissions for uid/gid 10001 (fs).
# 3. Parses /opt/fp/net.env safely, writes /run/systemd/network/20-wired.network.d/80-fp-static.conf,
#    reloads systemd-networkd, and waits until the static IPv4 address and default route are live.
set -euo pipefail

FP_ROOT="/opt/fp"
CONF_PATH="${FP_ROOT}/node.conf"
KEY_PATH="${FP_ROOT}/node.key"
NET_ENV_PATH="${FP_ROOT}/net.env"
DATA_DIR="${FP_ROOT}/data"
NETWORKD_RUN_DIR="/run/systemd/network"
DROPIN_DIR="${NETWORKD_RUN_DIR}/20-wired.network.d"
DROPIN_PATH="${DROPIN_DIR}/80-fp-static.conf"
FS_UID=10001
FS_GID=10001

die() {
  printf 'fp-vm-boot: ERROR: %s\n' "$*" >&2
  exit 1
}

log() {
  printf 'fp-vm-boot: %s\n' "$*"
}

require_regular_file() {
  local path="$1"
  [ ! -L "$path" ] || die "refusing symlink at ${path}"
  [ -f "$path" ] || die "missing required file: ${path}"
}

validate_ipv4() {
  local ip="$1"
  local label="$2"
  local IFS='.'
  local -a octets=()
  read -r -a octets <<< "$ip"
  [ "${#octets[@]}" -eq 4 ] || die "invalid IPv4 address for ${label}: ${ip}"
  local octet
  for octet in "${octets[@]}"; do
    [[ "$octet" =~ ^[0-9]{1,3}$ ]] || die "invalid IPv4 octet for ${label}: ${ip}"
    if (( 10#$octet > 255 )); then
      die "IPv4 octet out of range for ${label}: ${ip}"
    fi
  done
}

strip_quotes() {
  local val="$1"
  if [[ "$val" =~ ^\"(.*)\"$ ]]; then
    printf '%s' "${BASH_REMATCH[1]}"
  elif [[ "$val" =~ ^\'(.*)\'$ ]]; then
    printf '%s' "${BASH_REMATCH[1]}"
  else
    printf '%s' "$val"
  fi
}

mountpoint -q "$FP_ROOT" || die "${FP_ROOT} is not mounted"
[ ! -L "$FP_ROOT" ] || die "refusing symlink at ${FP_ROOT}"

require_regular_file "$CONF_PATH"
[ -s "$CONF_PATH" ] || die "${CONF_PATH} is empty"
require_regular_file "$KEY_PATH"
require_regular_file "$NET_ENV_PATH"

# Validate private key shape (64 hex chars) without ever printing key bytes.
key_trimmed="$(tr -d '[:space:]' < "$KEY_PATH")"
if [[ ! "$key_trimmed" =~ ^[0-9a-fA-F]{64}$ ]]; then
  die "${KEY_PATH} must contain exactly 64 hex characters (32-byte Ed25519 seed)"
fi
unset key_trimmed

# Enforce ownership and permissions for the unprivileged fs service account.
chmod 0755 "$FP_ROOT"
chown "0:${FS_GID}" "$CONF_PATH"
chmod 0640 "$CONF_PATH"
chown "${FS_UID}:${FS_GID}" "$KEY_PATH"
chmod 0600 "$KEY_PATH"
chown 0:0 "$NET_ENV_PATH"
chmod 0600 "$NET_ENV_PATH"

if [ -L "$DATA_DIR" ]; then
  die "refusing symlink at ${DATA_DIR}"
fi
mkdir -p "$DATA_DIR"
chown -R "${FS_UID}:${FS_GID}" "$DATA_DIR"
chmod 0750 "$DATA_DIR"

# Parse /opt/fp/net.env without executing it as shell code.
FP_VM_IP=""
FP_VM_PREFIX=""
FP_VM_GATEWAY=""
FP_VM_DNS=""

while IFS= read -r raw_line || [ -n "$raw_line" ]; do
  line="${raw_line%$'\r'}"
  # Skip blank lines and comments.
  [[ "$line" =~ ^[[:space:]]*(#.*)?$ ]] && continue
  [[ "$line" == *=* ]] || die "malformed line in ${NET_ENV_PATH}"
  key="${line%%=*}"
  val="$(strip_quotes "${line#*=}")"
  case "$key" in
    FP_VM_IP) FP_VM_IP="$val" ;;
    FP_VM_PREFIX) FP_VM_PREFIX="$val" ;;
    FP_VM_GATEWAY) FP_VM_GATEWAY="$val" ;;
    FP_VM_DNS) FP_VM_DNS="$val" ;;
    *) die "unexpected key '${key}' in ${NET_ENV_PATH}" ;;
  esac
done < "$NET_ENV_PATH"

[ -n "$FP_VM_IP" ] || die "missing FP_VM_IP in ${NET_ENV_PATH}"
[ -n "$FP_VM_PREFIX" ] || die "missing FP_VM_PREFIX in ${NET_ENV_PATH}"
[ -n "$FP_VM_GATEWAY" ] || die "missing FP_VM_GATEWAY in ${NET_ENV_PATH}"
[ -n "$FP_VM_DNS" ] || die "missing FP_VM_DNS in ${NET_ENV_PATH}"

validate_ipv4 "$FP_VM_IP" "FP_VM_IP"
validate_ipv4 "$FP_VM_GATEWAY" "FP_VM_GATEWAY"
[[ "$FP_VM_PREFIX" =~ ^[0-9]+$ ]] || die "invalid FP_VM_PREFIX: ${FP_VM_PREFIX}"
if (( 10#$FP_VM_PREFIX < 1 || 10#$FP_VM_PREFIX > 30 )); then
  die "FP_VM_PREFIX must be in 1..30 (got ${FP_VM_PREFIX})"
fi
[ "$FP_VM_IP" != "$FP_VM_GATEWAY" ] || die "FP_VM_GATEWAY cannot equal FP_VM_IP"

IFS=',' read -r -a dns_servers <<< "$FP_VM_DNS"
[ "${#dns_servers[@]}" -gt 0 ] || die "FP_VM_DNS must list at least one IPv4 server"
for server in "${dns_servers[@]}"; do
  [ -n "$server" ] || die "empty entry in FP_VM_DNS"
  validate_ipv4 "$server" "FP_VM_DNS"
done

# Write runtime systemd-networkd drop-in with explicit world-readable permissions
# so systemd-network can read it despite UMask=0077.
[ ! -L "$NETWORKD_RUN_DIR" ] || die "refusing symlink at ${NETWORKD_RUN_DIR}"
mkdir -p "$DROPIN_DIR"
[ ! -L "$DROPIN_DIR" ] || die "refusing symlink at ${DROPIN_DIR}"
chmod 0755 "$NETWORKD_RUN_DIR" "$DROPIN_DIR"
[ ! -L "$DROPIN_PATH" ] || die "refusing symlink at ${DROPIN_PATH}"

tmp_dropin="${DROPIN_DIR}/.80-fp-static.conf.tmp.$$"
rm -f "$tmp_dropin"
{
  printf '# Managed at runtime by fp-vm-boot (static IPv4).\n'
  printf '[Network]\n'
  printf 'DHCP=no\n'
  printf 'IPv6AcceptRA=no\n'
  printf 'LinkLocalAddressing=no\n'
  for server in "${dns_servers[@]}"; do
    printf 'DNS=%s\n' "$server"
  done
  printf '\n[Address]\n'
  printf 'Address=%s/%s\n' "$FP_VM_IP" "$FP_VM_PREFIX"
  printf 'DuplicateAddressDetection=ipv4\n'
  printf '\n[Route]\n'
  printf 'Destination=0.0.0.0/0\n'
  printf 'Gateway=%s\n' "$FP_VM_GATEWAY"
} > "$tmp_dropin"
chmod 0644 "$tmp_dropin"
mv -f "$tmp_dropin" "$DROPIN_PATH"

networkctl reload

# Locate the primary en*/eth* interface without relying on awk/jq.
iface=""
while IFS= read -r line; do
  dev="${line#*: }"
  dev="${dev%%:*}"
  dev="${dev%%@*}"
  case "$dev" in
    en*|eth*)
      iface="$dev"
      break
      ;;
  esac
done < <(ip -o link show)
[ -n "$iface" ] || die "no en*/eth* interface found"

# Wait up to 30s for the configured IPv4 address (non-tentative) and default gateway.
ready=0
for _ in $(seq 1 120); do
  addr_out="$(ip -4 -o addr show dev "$iface" 2>/dev/null || true)"
  if [[ "$addr_out" == *"inet ${FP_VM_IP}/${FP_VM_PREFIX} "* ]]; then
    if [[ "$addr_out" == *"dadfailed"* ]]; then
      die "IPv4 duplicate address detected for ${FP_VM_IP}/${FP_VM_PREFIX} on ${iface}"
    fi
    if [[ "$addr_out" != *"tentative"* ]]; then
      route_out="$(ip -4 route show dev "$iface" 2>/dev/null || true)"
      if [[ "$route_out" == *"default via ${FP_VM_GATEWAY}"* ]]; then
        ready=1
        break
      fi
    fi
  fi
  sleep 0.25
done

[ "$ready" -eq 1 ] || die "timed out waiting for ${FP_VM_IP}/${FP_VM_PREFIX} via ${FP_VM_GATEWAY} on ${iface}"

# Log TEE guest device visibility for boot diagnostics.
if [ -e /dev/sev-guest ]; then
  log "tee device present: /dev/sev-guest"
elif [ -e /dev/tdx_guest ]; then
  log "tee device present: /dev/tdx_guest"
else
  log "tee device absent (no /dev/sev-guest or /dev/tdx_guest)"
fi

log "ready: iface=${iface} ip=${FP_VM_IP}/${FP_VM_PREFIX} gw=${FP_VM_GATEWAY} dns=${FP_VM_DNS}"
