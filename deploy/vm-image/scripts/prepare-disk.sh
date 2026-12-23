#!/usr/bin/env bash
# Build an unencrypted GPT + ext4 raw data disk image for one Fingerprint Service CVM.
#
# Zero sudo, zero loop mount: uses `mke2fs -d` and `sfdisk` directly on sparse files.
# Stages:
#   fp/node.conf  (0644)
#   fp/node.key   (0600)
#   fp/net.env    (0644)
#   fp/data/      (0750)
# Guest boot (`fp-vm-boot.service`) enforces uid/gid 10001 (`fs`) and 0600/0750 modes.
set -euo pipefail

SECTOR_SIZE=512
EXT4_BLOCK_SIZE=4096
PART_START_SECTOR=2048
GPT_BACKUP_SECTORS=33
LINUX_FS_TYPE_GUID="0FC63DAF-8483-4772-8E79-3D69D8477DE4"
FIXED_TIMESTAMP="1700000000"

usage() {
  cat <<'EOF'
Usage: prepare-disk.sh --config <node.conf> --key <node.key> --net-env <net.env> --output <disk.raw> [--size-mib <N>]

Options:
  --config <path>    Path to node.conf (HOCON)
  --key <path>       Path to node.key (64-char hex Ed25519 seed)
  --net-env <path>   Path to net.env (FP_VM_IP, FP_VM_PREFIX, FP_VM_GATEWAY, FP_VM_DNS)
  --output <path>    Output raw disk image path (must not exist; created mode 0600)
  --size-mib <N>     Raw image size in MiB before qcow2 resize on host (default: 128, min: 32)
  -h, --help         Show this help
EOF
}

die() {
  printf 'prepare-disk: ERROR: %s\n' "$*" >&2
  exit 1
}

require_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "required command not found in PATH: $1"
}

require_regular_file() {
  local path="$1"
  local label="$2"
  [ ! -L "$path" ] || die "refusing symlink for ${label}: ${path}"
  [ -f "$path" ] || die "missing ${label}: ${path}"
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

CONFIG_FILE=""
KEY_FILE=""
NET_ENV_FILE=""
OUTPUT_FILE=""
SIZE_MIB="128"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --config) CONFIG_FILE="${2:?missing value for --config}"; shift 2 ;;
    --key) KEY_FILE="${2:?missing value for --key}"; shift 2 ;;
    --net-env) NET_ENV_FILE="${2:?missing value for --net-env}"; shift 2 ;;
    --output) OUTPUT_FILE="${2:?missing value for --output}"; shift 2 ;;
    --size-mib) SIZE_MIB="${2:?missing value for --size-mib}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done

if [ -z "$CONFIG_FILE" ] || [ -z "$KEY_FILE" ] || [ -z "$NET_ENV_FILE" ] || [ -z "$OUTPUT_FILE" ]; then
  usage >&2
  die "--config, --key, --net-env, and --output are all required"
fi

[[ "$SIZE_MIB" =~ ^[0-9]+$ ]] || die "--size-mib must be an integer (got ${SIZE_MIB})"
if (( SIZE_MIB < 32 )); then
  die "--size-mib must be at least 32 (got ${SIZE_MIB})"
fi

require_regular_file "$CONFIG_FILE" "--config"
require_regular_file "$KEY_FILE" "--key"
require_regular_file "$NET_ENV_FILE" "--net-env"
[ -s "$CONFIG_FILE" ] || die "--config file is empty: ${CONFIG_FILE}"

# Refuse overwriting any existing file or dangling symlink.
if [ -e "$OUTPUT_FILE" ] || [ -L "$OUTPUT_FILE" ]; then
  die "output disk image already exists: ${OUTPUT_FILE}"
fi

# Validate key shape without leaking key contents.
key_trimmed="$(tr -d '[:space:]' < "$KEY_FILE")"
if [[ ! "$key_trimmed" =~ ^[0-9a-fA-F]{64}$ ]]; then
  die "--key must contain exactly 64 hex characters (32-byte Ed25519 seed): ${KEY_FILE}"
fi
unset key_trimmed

# Validate required net.env keys are present.
for required_key in FP_VM_IP FP_VM_PREFIX FP_VM_GATEWAY FP_VM_DNS; do
  grep -Eq "^${required_key}=" "$NET_ENV_FILE" \
    || die "${NET_ENV_FILE} is missing required key ${required_key}"
done

require_cmd sfdisk
require_cmd mke2fs
require_cmd truncate
require_cmd dd

# Compute 4 KiB-aligned GPT partition geometry matching dstack-prepare.
disk_bytes=$(( SIZE_MIB * 1024 * 1024 ))
total_sectors=$(( disk_bytes / SECTOR_SIZE ))
last_usable=$(( total_sectors - 1 - GPT_BACKUP_SECTORS ))
raw_part_sectors=$(( last_usable - PART_START_SECTOR + 1 ))
sectors_per_block=$(( EXT4_BLOCK_SIZE / SECTOR_SIZE ))
part_sectors=$(( (raw_part_sectors / sectors_per_block) * sectors_per_block ))
part_bytes=$(( part_sectors * SECTOR_SIZE ))

output_parent="$(dirname -- "$OUTPUT_FILE")"
mkdir -p "$output_parent"
output_parent_abs="$(cd -- "$output_parent" && pwd)"
output_abs="${output_parent_abs}/$(basename -- "$OUTPUT_FILE")"

# Keep temp dir and raw disk 0700/0600 because the image carries node.key.
umask 077
work_dir="$(mktemp -d "${output_parent_abs}/.fp-disk-XXXXXX")"
cleanup() {
  rm -rf "$work_dir"
}
trap cleanup EXIT

stage_dir="${work_dir}/root"
mkdir -p "${stage_dir}/fp/data"
chmod 0755 "${stage_dir}/fp"
chmod 0750 "${stage_dir}/fp/data"
install -m 0644 "$CONFIG_FILE" "${stage_dir}/fp/node.conf"
install -m 0600 "$KEY_FILE" "${stage_dir}/fp/node.key"
install -m 0644 "$NET_ENV_FILE" "${stage_dir}/fp/net.env"

part_img="${work_dir}/part.ext4"
truncate -s "$part_bytes" "$part_img"
E2FSPROGS_FAKE_TIME="$FIXED_TIMESTAMP" mke2fs -q \
  -t ext4 \
  -b "$EXT4_BLOCK_SIZE" \
  -O '^orphan_file' \
  -E 'root_owner=0:0,lazy_itable_init=0,lazy_journal_init=0' \
  -d "$stage_dir" \
  "$part_img"

disk_tmp="${work_dir}/disk.raw"
truncate -s "$disk_bytes" "$disk_tmp"
sfdisk --quiet "$disk_tmp" <<EOF
label: gpt
first-lba: ${PART_START_SECTOR}
start=${PART_START_SECTOR}, size=${part_sectors}, type=${LINUX_FS_TYPE_GUID}, name="dstack-data"
EOF

# Copy ext4 partition at 1 MiB offset (256 x 4096-byte blocks = 1,048,576 bytes).
dd if="$part_img" of="$disk_tmp" bs=4096 seek=256 conv=notrunc,sparse status=none
chmod 0600 "$disk_tmp"

# Publish without clobbering any existing file or symlink.
ln "$disk_tmp" "$output_abs" || die "failed to publish disk image (target may already exist): ${output_abs}"
rm -f "$disk_tmp"

disk_sha256="$(sha256_file "$output_abs")"
printf 'prepare-disk: wrote %s (%s MiB raw, mode 0600, sha256=%s)\n' \
  "$output_abs" "$SIZE_MIB" "$disk_sha256"
