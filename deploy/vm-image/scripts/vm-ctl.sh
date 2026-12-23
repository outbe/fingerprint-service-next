#!/usr/bin/env bash
# Thin dstack-vmm pRPC lifecycle wrapper for Fingerprint Service CVMs.
#
# Communicates over ${DSTACK_VMM_SOCK:-$HOME/.dstack-vmm/run/vmm.sock} using curl + jq
# and follows the safe CreateVm(stopped:true) -> GetInfo verify -> qcow2 hda.img -> StartVm flow.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
DEFAULT_COMPOSE="${SCRIPT_DIR}/../app-compose.json"
DSTACK_VMM_HOME="${DSTACK_VMM_HOME:-${HOME}/.dstack-vmm}"
DSTACK_VMM_SOCK="${DSTACK_VMM_SOCK:-${DSTACK_VMM_HOME}/run/vmm.sock}"
CLEANUP_DIR=""

cleanup_tmp() {
  if [ -n "${CLEANUP_DIR:-}" ] && [ -d "$CLEANUP_DIR" ]; then
    rm -rf "$CLEANUP_DIR"
  fi
}
trap cleanup_tmp EXIT

usage() {
  cat <<'EOF'
Usage: vm-ctl.sh <command> [options]

Environment:
  DSTACK_VMM_HOME   dstack VMM root directory (default: ~/.dstack-vmm)
  DSTACK_VMM_SOCK   dstack VMM unix socket (default: $DSTACK_VMM_HOME/run/vmm.sock)

Commands:
  publish-image --archive <fp-vm-image-*.tar.zst> [--name <image_name>]
  deploy        --name <vm_name> --image <image_name> --disk <disk.raw>
                [--vcpu 2] [--memory 2048] [--disk-gib 10] [--bridge obr0]
                [--compose <app-compose.json>] [--no-tee]
  status        [--name <vm_name> | --id <vm_id>]
  logs          (--name <vm_name> | --id <vm_id>) [--lines 200]
  start         (--name <vm_name> | --id <vm_id>)
  shutdown      (--name <vm_name> | --id <vm_id>) [--wait 60]
  stop          (--name <vm_name> | --id <vm_id>)
  update-image  (--name <vm_name> | --id <vm_id>) --image <image_name>
  remove        (--name <vm_name> | --id <vm_id>) [--force]
EOF
}

die() {
  printf 'vm-ctl: ERROR: %s\n' "$*" >&2
  exit 1
}

log() {
  printf 'vm-ctl: %s\n' "$*"
}

require_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "required command not found in PATH: $1"
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

validate_uuid() {
  local vm_id="$1"
  [[ "$vm_id" =~ ^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$ ]] \
    || die "invalid VM UUID: ${vm_id}"
}

require_socket() {
  [ -S "$DSTACK_VMM_SOCK" ] || die "dstack VMM socket not found: ${DSTACK_VMM_SOCK}"
}

prpc_post() {
  local method="$1"
  local payload="$2"
  require_socket
  local raw http_code body
  raw="$(curl -sS --unix-socket "$DSTACK_VMM_SOCK" \
    -H 'Content-Type: application/json' \
    -w $'\n%{http_code}' \
    -X POST "http://localhost/prpc/${method}?json" \
    --data-binary "$payload")"
  http_code="${raw##*$'\n'}"
  body="${raw%$'\n'*}"
  if [[ ! "$http_code" =~ ^2[0-9][0-9]$ ]]; then
    die "pRPC ${method} failed (HTTP ${http_code}): ${body}"
  fi
  if [ -z "${body// /}" ]; then
    printf '{}'
  else
    printf '%s' "$body"
  fi
}

vmm_status_all() {
  prpc_post "Status" '{"ids":[],"brief":false,"keyword":"","page":0,"page_size":0,"status":""}'
}

resolve_vm_id() {
  local name="$1"
  local vm_id="$2"
  if [ -n "$vm_id" ] && [ -n "$name" ]; then
    die "specify only one of --name or --id"
  fi
  if [ -n "$vm_id" ]; then
    validate_uuid "$vm_id"
    printf '%s' "$vm_id"
    return
  fi
  [ -n "$name" ] || die "either --name or --id is required"
  local status_json matches count
  status_json="$(vmm_status_all)"
  matches="$(jq -r --arg n "$name" '[.vms[]? | select(.name == $n) | .id] | .[]' <<< "$status_json")"
  count="$(printf '%s\n' "$matches" | sed '/^$/d' | wc -l | tr -d ' ')"
  if [ "$count" -eq 0 ]; then
    die "VM not found: ${name}"
  elif [ "$count" -gt 1 ]; then
    die "multiple VMs matched name '${name}'; pass --id instead"
  fi
  validate_uuid "$matches"
  printf '%s' "$matches"
}

cmd_publish_image() {
  require_cmd tar
  require_cmd zstd
  local archive="" image_name=""
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --archive) archive="${2:?missing --archive}"; shift 2 ;;
      --name) image_name="${2:?missing --name}"; shift 2 ;;
      -h|--help) usage; exit 0 ;;
      *) die "unknown option for publish-image: $1" ;;
    esac
  done
  [ -n "$archive" ] || die "publish-image requires --archive"
  if [ ! -f "$archive" ] || [ -L "$archive" ]; then die "archive is not a regular file: ${archive}"; fi

  local images_root="${DSTACK_VMM_HOME}/image"
  mkdir -p "$images_root"
  local tmp_dir
  tmp_dir="$(mktemp -d "${images_root}/.fp-image-stage.XXXXXX")"
  CLEANUP_DIR="$tmp_dir"

  zstd -dc "$archive" | tar -xf - -C "$tmp_dir"
  [ -f "${tmp_dir}/metadata.json" ] || die "archive is missing metadata.json"
  [ -f "${tmp_dir}/digest.txt" ] || die "archive is missing digest.txt"

  local digest
  digest="$(tr -d '[:space:]' < "${tmp_dir}/digest.txt" | tr '[:upper:]' '[:lower:]')"
  [[ "$digest" =~ ^[0-9a-f]{64}$ ]] || die "invalid digest.txt: ${digest}"

  if [ -f "${tmp_dir}/sha256sum.txt" ]; then
    (cd -- "$tmp_dir" && sha256sum -c --quiet sha256sum.txt)
  fi

  if [ -z "$image_name" ]; then
    image_name="fp-dev-${digest:0:16}"
  fi
  [[ "$image_name" =~ ^[A-Za-z0-9._-]+$ ]] || die "invalid image name: ${image_name}"

  local target_dir="${images_root}/${image_name}"
  if [ -d "$target_dir" ]; then
    [ -f "${target_dir}/digest.txt" ] || die "existing image dir lacks digest.txt: ${target_dir}"
    local existing_digest
    existing_digest="$(tr -d '[:space:]' < "${target_dir}/digest.txt" | tr '[:upper:]' '[:lower:]')"
    [ "$existing_digest" = "$digest" ] \
      || die "image '${image_name}' already exists with different digest (${existing_digest} != ${digest})"
    log "reusing existing image '${image_name}' (digest=${digest})"
    return
  fi

  chmod 0755 "$tmp_dir"
  mv "$tmp_dir" "$target_dir"
  CLEANUP_DIR=""
  log "published image '${image_name}' at ${target_dir} (digest=${digest})"
}

cmd_deploy() {
  require_cmd curl
  require_cmd jq
  require_cmd qemu-img
  local name="" image="" raw_disk="" vcpu="2" memory="2048" disk_gib="10" bridge="obr0"
  local compose_path="$DEFAULT_COMPOSE" no_tee="false"
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --name) name="${2:?missing --name}"; shift 2 ;;
      --image) image="${2:?missing --image}"; shift 2 ;;
      --disk) raw_disk="${2:?missing --disk}"; shift 2 ;;
      --vcpu) vcpu="${2:?missing --vcpu}"; shift 2 ;;
      --memory) memory="${2:?missing --memory}"; shift 2 ;;
      --disk-gib) disk_gib="${2:?missing --disk-gib}"; shift 2 ;;
      --bridge) bridge="${2:?missing --bridge}"; shift 2 ;;
      --compose) compose_path="${2:?missing --compose}"; shift 2 ;;
      --no-tee) no_tee="true"; shift ;;
      -h|--help) usage; exit 0 ;;
      *) die "unknown option for deploy: $1" ;;
    esac
  done

  if [ -z "$name" ] || [ -z "$image" ] || [ -z "$raw_disk" ]; then die "deploy requires --name, --image, and --disk"; fi
  [[ "$vcpu" =~ ^[1-9][0-9]*$ ]] || die "invalid --vcpu: ${vcpu}"
  [[ "$memory" =~ ^[1-9][0-9]*$ ]] || die "invalid --memory: ${memory}"
  [[ "$disk_gib" =~ ^[1-9][0-9]*$ ]] || die "invalid --disk-gib: ${disk_gib}"
  if [ ! -f "$raw_disk" ] || [ -L "$raw_disk" ]; then die "raw disk not found or symlink: ${raw_disk}"; fi
  if [ ! -f "$compose_path" ] || [ -L "$compose_path" ]; then die "app-compose.json not found: ${compose_path}"; fi

  local image_dir="${DSTACK_VMM_HOME}/image/${image}"
  if [ ! -f "${image_dir}/metadata.json" ] || [ ! -f "${image_dir}/digest.txt" ]; then
    die "published image '${image}' not found under ${DSTACK_VMM_HOME}/image"
  fi

  # Refuse duplicate VM names.
  local existing_id
  existing_id="$(vmm_status_all | jq -r --arg n "$name" '.vms[]? | select(.name == $n) | .id' | head -n1)"
  [ -z "$existing_id" ] || die "VM named '${name}' already exists (id=${existing_id})"

  local compose_sha app_id create_payload create_resp vm_id
  compose_sha="$(sha256_file "$compose_path")"
  app_id="${compose_sha:0:40}"

  create_payload="$(jq -n \
    --arg name "$name" \
    --arg image "$image" \
    --rawfile compose_file "$compose_path" \
    --argjson vcpu "$vcpu" \
    --argjson memory "$memory" \
    --argjson disk_size "$disk_gib" \
    --arg app_id "$app_id" \
    --argjson no_tee "$no_tee" \
    --arg bridge "$bridge" \
    '{
      name: $name,
      image: $image,
      compose_file: $compose_file,
      vcpu: $vcpu,
      memory: $memory,
      disk_size: $disk_size,
      ports: [],
      app_id: $app_id,
      user_config: "",
      hugepages: false,
      pin_numa: false,
      stopped: true,
      no_tee: $no_tee,
      networking: { mode: "bridge", bridge_name: $bridge },
      annotations: { managed_by: "fp-vm-ctl" }
    }')"

  create_resp="$(prpc_post "CreateVm" "$create_payload")"
  vm_id="$(jq -r '.id // empty' <<< "$create_resp")"
  validate_uuid "$vm_id"
  log "created stopped VM '${name}' (id=${vm_id}, app_id=${app_id})"

  # Verify the VM is strictly stopped and never booted before substituting hda.img.
  local info_resp found running status boot_progress events_len
  info_resp="$(prpc_post "GetInfo" "$(jq -n --arg id "$vm_id" '{id: $id}')")"
  found="$(jq -r 'if .found == true then "true" else "false" end' <<< "$info_resp")"
  running="$(jq -r 'if .info.running == false then "false" else "true" end' <<< "$info_resp")"
  status="$(jq -r '.info.status // ""' <<< "$info_resp")"
  boot_progress="$(jq -r '.info.boot_progress // ""' <<< "$info_resp")"
  events_len="$(jq -r '(.info.events // []) | length' <<< "$info_resp")"

  [ "$found" = "true" ] || die "GetInfo did not find newly created VM ${vm_id}"
  if [ "$running" != "false" ] || [ "$status" != "stopped" ] || [ -n "$boot_progress" ] || [ "$events_len" != "0" ]; then
    die "refusing hda.img replacement on VM ${vm_id} (running=${running}, status=${status}, boot_progress=${boot_progress}, events=${events_len})"
  fi

  local vm_dir="${DSTACK_VMM_HOME}/vm/${vm_id}"
  [ ! -L "$vm_dir" ] || die "refusing symlink VM directory: ${vm_dir}"
  mkdir -p "$vm_dir"
  local target_hda="${vm_dir}/hda.img"
  [ ! -L "$target_hda" ] || die "refusing to overwrite symlink at ${target_hda}"

  local stage_dir
  stage_dir="$(mktemp -d "${vm_dir}/.hda-stage.XXXXXX")"
  CLEANUP_DIR="$stage_dir"

  qemu-img convert -f raw -O qcow2 "$raw_disk" "${stage_dir}/hda.img"
  qemu-img resize -f qcow2 "${stage_dir}/hda.img" "${disk_gib}G" >/dev/null
  chmod 0600 "${stage_dir}/hda.img"
  mv -f "${stage_dir}/hda.img" "$target_hda"
  rm -rf "$stage_dir"
  CLEANUP_DIR=""
  log "staged ${disk_gib}G qcow2 data disk at ${target_hda}"

  prpc_post "StartVm" "$(jq -n --arg id "$vm_id" '{id: $id}')" >/dev/null
  log "started VM '${name}' (id=${vm_id}, image=${image}, vcpu=${vcpu}, memory=${memory}MiB)"
}

cmd_status() {
  require_cmd curl
  require_cmd jq
  local name="" vm_id=""
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --name) name="${2:?missing --name}"; shift 2 ;;
      --id) vm_id="${2:?missing --id}"; shift 2 ;;
      -h|--help) usage; exit 0 ;;
      *) die "unknown option for status: $1" ;;
    esac
  done
  if [ -n "$name" ] || [ -n "$vm_id" ]; then
    local resolved
    resolved="$(resolve_vm_id "$name" "$vm_id")"
    prpc_post "GetInfo" "$(jq -n --arg id "$resolved" '{id: $id}')" | jq .
  else
    vmm_status_all | jq '[.vms[]? | {id, name, status, running, uptime, boot_progress, image: .configuration.image, vcpu: .configuration.vcpu, memory: .configuration.memory}]'
  fi
}

cmd_logs() {
  require_cmd curl
  require_cmd jq
  local name="" vm_id="" lines="200"
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --name) name="${2:?missing --name}"; shift 2 ;;
      --id) vm_id="${2:?missing --id}"; shift 2 ;;
      --lines) lines="${2:?missing --lines}"; shift 2 ;;
      -h|--help) usage; exit 0 ;;
      *) die "unknown option for logs: $1" ;;
    esac
  done
  [[ "$lines" =~ ^[1-9][0-9]*$ ]] || die "invalid --lines: ${lines}"
  local resolved
  resolved="$(resolve_vm_id "$name" "$vm_id")"
  require_socket
  curl -fsS --unix-socket "$DSTACK_VMM_SOCK" \
    "http://localhost/logs?id=${resolved}&follow=false&ansi=false&lines=${lines}"
}

cmd_start() {
  require_cmd curl
  require_cmd jq
  local name="" vm_id=""
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --name) name="${2:?missing --name}"; shift 2 ;;
      --id) vm_id="${2:?missing --id}"; shift 2 ;;
      -h|--help) usage; exit 0 ;;
      *) die "unknown option for start: $1" ;;
    esac
  done
  local resolved
  resolved="$(resolve_vm_id "$name" "$vm_id")"
  prpc_post "StartVm" "$(jq -n --arg id "$resolved" '{id: $id}')" >/dev/null
  log "started VM ${resolved}"
}

cmd_shutdown() {
  require_cmd curl
  require_cmd jq
  local name="" vm_id="" wait_secs="60"
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --name) name="${2:?missing --name}"; shift 2 ;;
      --id) vm_id="${2:?missing --id}"; shift 2 ;;
      --wait) wait_secs="${2:?missing --wait}"; shift 2 ;;
      -h|--help) usage; exit 0 ;;
      *) die "unknown option for shutdown: $1" ;;
    esac
  done
  [[ "$wait_secs" =~ ^[0-9]+$ ]] || die "invalid --wait: ${wait_secs}"
  local resolved
  resolved="$(resolve_vm_id "$name" "$vm_id")"
  prpc_post "ShutdownVm" "$(jq -n --arg id "$resolved" '{id: $id}')" >/dev/null
  log "requested graceful shutdown for VM ${resolved}"
  if [ "$wait_secs" -gt 0 ]; then
    local i info running status
    for (( i = 0; i < wait_secs; i++ )); do
      info="$(prpc_post "GetInfo" "$(jq -n --arg id "$resolved" '{id: $id}')")"
      running="$(jq -r 'if .info.running == false then "false" else "true" end' <<< "$info")"
      status="$(jq -r '.info.status // ""' <<< "$info")"
      if [ "$running" = "false" ] && { [ "$status" = "exited" ] || [ "$status" = "stopped" ]; }; then
        log "VM ${resolved} reached status=${status}"
        return
      fi
      sleep 1
    done
    die "timed out after ${wait_secs}s waiting for VM ${resolved} to shut down"
  fi
}

cmd_stop() {
  require_cmd curl
  require_cmd jq
  local name="" vm_id=""
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --name) name="${2:?missing --name}"; shift 2 ;;
      --id) vm_id="${2:?missing --id}"; shift 2 ;;
      -h|--help) usage; exit 0 ;;
      *) die "unknown option for stop: $1" ;;
    esac
  done
  local resolved
  resolved="$(resolve_vm_id "$name" "$vm_id")"
  prpc_post "StopVm" "$(jq -n --arg id "$resolved" '{id: $id}')" >/dev/null
  log "force-stopped VM ${resolved}"
}

cmd_update_image() {
  require_cmd curl
  require_cmd jq
  local name="" vm_id="" image=""
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --name) name="${2:?missing --name}"; shift 2 ;;
      --id) vm_id="${2:?missing --id}"; shift 2 ;;
      --image) image="${2:?missing --image}"; shift 2 ;;
      -h|--help) usage; exit 0 ;;
      *) die "unknown option for update-image: $1" ;;
    esac
  done
  [ -n "$image" ] || die "update-image requires --image"
  local image_dir="${DSTACK_VMM_HOME}/image/${image}"
  if [ ! -f "${image_dir}/metadata.json" ] || [ ! -f "${image_dir}/digest.txt" ]; then
    die "published image '${image}' not found under ${DSTACK_VMM_HOME}/image"
  fi
  local resolved
  resolved="$(resolve_vm_id "$name" "$vm_id")"
  prpc_post "UpdateVm" "$(jq -n --arg id "$resolved" --arg image "$image" '{id: $id, image: $image}')" >/dev/null
  log "updated VM ${resolved} image to '${image}'"
}

cmd_remove() {
  require_cmd curl
  require_cmd jq
  local name="" vm_id="" force="false"
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --name) name="${2:?missing --name}"; shift 2 ;;
      --id) vm_id="${2:?missing --id}"; shift 2 ;;
      --force) force="true"; shift ;;
      -h|--help) usage; exit 0 ;;
      *) die "unknown option for remove: $1" ;;
    esac
  done
  local resolved info running
  resolved="$(resolve_vm_id "$name" "$vm_id")"
  info="$(prpc_post "GetInfo" "$(jq -n --arg id "$resolved" '{id: $id}')")"
  running="$(jq -r 'if .info.running == false then "false" else "true" end' <<< "$info")"
  if [ "$running" = "true" ]; then
    if [ "$force" = "true" ]; then
      prpc_post "StopVm" "$(jq -n --arg id "$resolved" '{id: $id}')" >/dev/null
    else
      die "VM ${resolved} is still running; stop it first or pass --force"
    fi
  fi
  prpc_post "RemoveVm" "$(jq -n --arg id "$resolved" '{id: $id}')" >/dev/null
  log "removed VM ${resolved}"
}

subcmd="${1:-}"
[ -n "$subcmd" ] || { usage >&2; exit 2; }
shift

case "$subcmd" in
  publish-image) cmd_publish_image "$@" ;;
  deploy) cmd_deploy "$@" ;;
  status) cmd_status "$@" ;;
  logs) cmd_logs "$@" ;;
  start) cmd_start "$@" ;;
  shutdown) cmd_shutdown "$@" ;;
  stop) cmd_stop "$@" ;;
  update-image) cmd_update_image "$@" ;;
  remove) cmd_remove "$@" ;;
  -h|--help) usage ;;
  *) usage >&2; die "unknown command: ${subcmd}" ;;
esac
