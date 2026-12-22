#!/usr/bin/env bash
# Build a reproducible dstack mkosi CVM image for fingerprint-service-next.
#
# - Compiles portable x86-64-v3 `node-full` and `cli` inside rust:1.99.1-bookworm
#   (glibc 2.36) unless --bin-dir is provided.
# - Clones dstack at the pinned revision, verifies SHA-256 of patches 0001..0005,
#   stages the guest overlay + binaries, and runs dstack repro-build.sh.
# - Packs a deterministic .tar.zst distribution archive (mode 0644, excluding
#   build-only disk.raw) and writes vm-image-manifest.json + SHA256SUMS.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
VM_IMAGE_DIR="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd -- "${VM_IMAGE_DIR}/../.." && pwd)"

DSTACK_COMMIT="c88f60e781a62d542e0843b333f18a48d1458b88"
DEFAULT_DSTACK_REPO="https://github.com/Dstack-TEE/dstack.git"
RUST_BUILDER_IMAGE="rust:1.99.1-bookworm"
DEFAULT_MKOSI_IMAGE="dstack-mkosi-build"
MAX_GLIBC_MAJOR=2
MAX_GLIBC_MINOR=36

PINNED_PATCHES=(
  "0001-unencrypted-ext4-data-disk.patch:da37103205ac55ea2c1d52d1c6f490cfd63fb043ba2f01c5d3d0c27f998dee82"
  "0002-sev-crate-8-report-version-5.patch:bdfe6cc672621696f4c20ceddfd51d0528d64abf5172d6ab775b3d6b5a57ae9f"
  "0003-squashfs-root-mode-0755.patch:d97dc640ed27e7b9263c481f523f5aafb470d00efac4bd73d4f2137fc155738f"
  "0004-repro-build-load-and-env.patch:eaaa79522b654c8d4bc262baf369700360147c757b81edf135e2fa803409c22a"
  "0005-repro-build-ownership-and-cleanup.patch:d96a1a5562c5a95990af4f737e3af85419e42a399ba52e54a3138e22b6d1de6b"
)

usage() {
  cat <<'EOF'
Usage: build-vm-image.sh --output <dir> [options]

Options:
  --output <dir>         New directory to receive built VM image artifacts (must not exist)
  --bin-dir <dir>        Directory with prebuilt x86-64-v3 Linux `node-full` and `cli` binaries
  --flavors <list>       Comma-separated dstack flavors: dev, prod (default: dev)
  --dstack-repo <url>    Git URL or local path of dstack repo (default: upstream GitHub)
  --jobs <n>             Build parallelism for mkosi/repro-build (default: 4)
  --mkosi-image <tag>    Docker tag for dstack mkosi helper image (default: dstack-mkosi-build)
  --cpuset-cpus <set>    Optional DOCKER_CPUSET_CPUS value (e.g. 0-3)
  --docker <bin>         Docker CLI binary (default: docker)
  -h, --help             Show this help
EOF
}

die() {
  printf 'build-vm-image: ERROR: %s\n' "$*" >&2
  exit 1
}

log() {
  printf 'build-vm-image: %s\n' "$*"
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

check_binary_glibc() {
  local bin_path="$1"
  [ -f "$bin_path" ] || die "missing binary: ${bin_path}"
  if command -v readelf >/dev/null 2>&1; then
    local arch_line
    arch_line="$(readelf -h "$bin_path" | grep -E 'Machine:' || true)"
    [[ "$arch_line" == *"X86-64"* ]] || die "${bin_path} is not an x86-64 ELF binary (${arch_line})"
    local max_ver
    max_ver="$(readelf -sW "$bin_path" 2>/dev/null \
      | grep -oE 'GLIBC_[0-9]+\.[0-9]+' \
      | sed 's/^GLIBC_//' \
      | sort -t. -k1,1n -k2,2n \
      | tail -n1 || true)"
    if [ -n "$max_ver" ]; then
      local maj="${max_ver%%.*}"
      local min="${max_ver#*.}"
      if (( maj > MAX_GLIBC_MAJOR || (maj == MAX_GLIBC_MAJOR && min > MAX_GLIBC_MINOR) )); then
        die "${bin_path} requires GLIBC_${max_ver} (> ${MAX_GLIBC_MAJOR}.${MAX_GLIBC_MINOR})"
      fi
      log "verified ${bin_path##*/}: x86-64 ELF, max GLIBC_${max_ver}"
    fi
  fi
}

OUTPUT_DIR=""
BIN_DIR=""
FLAVORS_RAW="dev"
DSTACK_REPO="$DEFAULT_DSTACK_REPO"
JOBS="4"
MKOSI_IMAGE="$DEFAULT_MKOSI_IMAGE"
CPUSET_CPUS=""
DOCKER_BIN="${DOCKER:-docker}"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --output) OUTPUT_DIR="${2:?missing value for --output}"; shift 2 ;;
    --bin-dir) BIN_DIR="${2:?missing value for --bin-dir}"; shift 2 ;;
    --flavors) FLAVORS_RAW="${2:?missing value for --flavors}"; shift 2 ;;
    --dstack-repo) DSTACK_REPO="${2:?missing value for --dstack-repo}"; shift 2 ;;
    --jobs) JOBS="${2:?missing value for --jobs}"; shift 2 ;;
    --mkosi-image) MKOSI_IMAGE="${2:?missing value for --mkosi-image}"; shift 2 ;;
    --cpuset-cpus) CPUSET_CPUS="${2:?missing value for --cpuset-cpus}"; shift 2 ;;
    --docker) DOCKER_BIN="${2:?missing value for --docker}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done

[ -n "$OUTPUT_DIR" ] || { usage >&2; die "--output is required"; }
if [ -e "$OUTPUT_DIR" ] || [ -L "$OUTPUT_DIR" ]; then die "output directory already exists: ${OUTPUT_DIR}"; fi
[[ "$JOBS" =~ ^[1-9][0-9]*$ ]] || die "--jobs must be a positive integer (got ${JOBS})"

# Parse and validate flavors.
FLAVORS=()
IFS=',' read -r -a raw_flavors <<< "$FLAVORS_RAW"
for item in "${raw_flavors[@]}"; do
  case "$item" in
    dev|prod)
      seen=0
      for existing in "${FLAVORS[@]:-}"; do
        [ "$existing" = "$item" ] && seen=1
      done
      [ "$seen" -eq 0 ] && FLAVORS+=("$item")
      ;;
    "") ;;
    *) die "unsupported flavor '${item}' (expected dev or prod)" ;;
  esac
done
[ "${#FLAVORS[@]}" -gt 0 ] || die "at least one flavor is required"

require_cmd git
require_cmd "$DOCKER_BIN"
require_cmd tar
require_cmd zstd
require_cmd jq

# Verify all 5 pinned dstack patches before doing any build work.
PATCH_DIR="${VM_IMAGE_DIR}/patches"
PATCH_MANIFEST_JSON="[]"
for entry in "${PINNED_PATCHES[@]}"; do
  name="${entry%%:*}"
  expected="${entry#*:}"
  path="${PATCH_DIR}/${name}"
  [ -f "$path" ] || die "missing pinned patch: ${path}"
  actual="$(sha256_file "$path")"
  [ "$actual" = "$expected" ] || die "patch ${name} digest mismatch: expected ${expected}, got ${actual}"
  PATCH_MANIFEST_JSON="$(jq --arg n "$name" --arg s "$actual" '. + [{name: $n, sha256: $s}]' <<< "$PATCH_MANIFEST_JSON")"
done
log "verified ${#PINNED_PATCHES[@]} pinned dstack patches"

# Resolve source commit (warn if working tree has local changes).
SOURCE_COMMIT="$(git -C "$REPO_ROOT" rev-parse HEAD)"
if [ -n "$(git -C "$REPO_ROOT" status --porcelain)" ]; then
  log "WARNING: repository checkout has uncommitted changes; source_commit=${SOURCE_COMMIT}-dirty"
  SOURCE_COMMIT="${SOURCE_COMMIT}-dirty"
fi

# Create parent and isolated scratch workspace.
OUTPUT_PARENT="$(dirname -- "$OUTPUT_DIR")"
mkdir -p "$OUTPUT_PARENT"
OUTPUT_PARENT_ABS="$(cd -- "$OUTPUT_PARENT" && pwd)"
OUTPUT_ABS="${OUTPUT_PARENT_ABS}/$(basename -- "$OUTPUT_DIR")"

WORK_DIR="$(mktemp -d "${OUTPUT_PARENT_ABS}/.fp-vm-image-XXXXXX")"
cleanup() {
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT

# Step 1: Obtain portable x86-64-v3 Linux binaries (`node-full`, `cli`).
STAGED_BIN_DIR="${WORK_DIR}/bins"
mkdir -p "$STAGED_BIN_DIR"

if [ -n "$BIN_DIR" ]; then
  [ -d "$BIN_DIR" ] || die "--bin-dir does not exist: ${BIN_DIR}"
  for bin in node-full cli; do
    [ -f "${BIN_DIR}/${bin}" ] || die "missing ${bin} in ${BIN_DIR}"
    install -m 0755 "${BIN_DIR}/${bin}" "${STAGED_BIN_DIR}/${bin}"
  done
  log "using prebuilt binaries from ${BIN_DIR}"
else
  log "building portable x86-64-v3 node-full and cli in ${RUST_BUILDER_IMAGE}"
  docker_args=(
    run --rm -i --platform linux/amd64
    -v "${REPO_ROOT}:/src:ro"
    -v "${STAGED_BIN_DIR}:/out"
    -e "CARGO_TARGET_DIR=/tmp/target"
    -e "CARGO_INCREMENTAL=0"
    -e "RUSTFLAGS=-D warnings -C target-cpu=x86-64-v3"
    -e "CFLAGS_x86_64_unknown_linux_gnu=-march=x86-64-v3"
    -e "CXXFLAGS_x86_64_unknown_linux_gnu=-march=x86-64-v3"
    -e "CARGO_BUILD_JOBS=${JOBS}"
  )
  if [ -n "$CPUSET_CPUS" ]; then
    docker_args+=(--cpuset-cpus "$CPUSET_CPUS")
  fi
  "$DOCKER_BIN" "${docker_args[@]}" "$RUST_BUILDER_IMAGE" bash -euo pipefail -s <<'CONTAINER_EOF'
    TARGET_UID="$(stat -c %u /out)"
    TARGET_GID="$(stat -c %g /out)"
    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends cmake clang >/dev/null
    rustup component add rustfmt >/dev/null
    mkdir -p /tmp/src
    tar -C /src --exclude='./target' --exclude='./.git' -cf - . | tar -C /tmp/src -xf -
    cd /tmp/src
    cargo build --release --locked -p fp-bin --bin node-full --bin cli
    for bin in node-full cli; do
      install -m 0755 "/tmp/target/release/${bin}" "/out/${bin}"
      ldd "/out/${bin}"
    done
    chown "${TARGET_UID}:${TARGET_GID}" /out/node-full /out/cli
CONTAINER_EOF
fi

for bin in node-full cli; do
  check_binary_glibc "${STAGED_BIN_DIR}/${bin}"
done
NODE_FULL_SHA256="$(sha256_file "${STAGED_BIN_DIR}/node-full")"
CLI_SHA256="$(sha256_file "${STAGED_BIN_DIR}/cli")"

# Step 2: Clone dstack at pinned commit and apply patches 0001..0005.
DSTACK_SRC="${WORK_DIR}/dstack-fp"
log "cloning dstack (${DSTACK_COMMIT})"
git clone --quiet --no-hardlinks "$DSTACK_REPO" "$DSTACK_SRC"
git -C "$DSTACK_SRC" checkout --quiet "$DSTACK_COMMIT"
for entry in "${PINNED_PATCHES[@]}"; do
  name="${entry%%:*}"
  git -C "$DSTACK_SRC" apply "${PATCH_DIR}/${name}"
done

# Step 3: Stage guest overlay and binaries into dstack mkosi.skeleton.
SKELETON="${DSTACK_SRC}/os/mkosi/mkosi.skeleton"
mkdir -p "${SKELETON}/usr/local/bin"
cp -a "${VM_IMAGE_DIR}/overlay/." "${SKELETON}/"
install -m 0755 "${STAGED_BIN_DIR}/node-full" "${SKELETON}/usr/local/bin/node-full"
install -m 0755 "${STAGED_BIN_DIR}/cli" "${SKELETON}/usr/local/bin/cli"
chmod 0755 "${SKELETON}/usr/local/bin/fp-vm-boot.sh"

# Ensure the systemd-networkd-wait-online mask symlink points to /dev/null.
mask_link="${SKELETON}/etc/systemd/system/systemd-networkd-wait-online.service"
[ -L "$mask_link" ] || die "expected mask symlink at ${mask_link}"
[ "$(readlink "$mask_link")" = "/dev/null" ] || die "unexpected mask target at ${mask_link}"

# Commit overlay deterministically using dstack's committer date.
COMMIT_DATE="$(git -C "$DSTACK_SRC" log -1 --format=%cI "$DSTACK_COMMIT")"
git -C "$DSTACK_SRC" add -A
GIT_AUTHOR_DATE="$COMMIT_DATE" GIT_COMMITTER_DATE="$COMMIT_DATE" \
  git -C "$DSTACK_SRC" \
    -c user.name="fp-image-build" \
    -c user.email="fp-image-build@localhost" \
    commit --quiet -m "fingerprint-service CVM overlay"
OVERLAY_COMMIT="$(git -C "$DSTACK_SRC" rev-parse HEAD)"

# Step 4: Run dstack repro-build.sh at low CPU/IO priority.
mkdir -p "$OUTPUT_ABS"
FLAVORS_ENV="${FLAVORS[*]}"
log "running dstack repro-build.sh (FLAVORS='${FLAVORS_ENV}', JOBS=${JOBS})"
repro_env=(
  "FLAVORS=${FLAVORS_ENV}"
  "JOBS=${JOBS}"
  "DSTACK_MKOSI_IMAGE=${MKOSI_IMAGE}"
  "DOCKER=${DOCKER_BIN}"
)
if [ -n "$CPUSET_CPUS" ]; then
  repro_env+=("DOCKER_CPUSET_CPUS=${CPUSET_CPUS}")
fi

repro_cmd=("${DSTACK_SRC}/os/mkosi/repro-build/repro-build.sh" -o "$OUTPUT_ABS")
if command -v ionice >/dev/null 2>&1; then
  env "${repro_env[@]}" nice -n 19 ionice -c3 "${repro_cmd[@]}"
else
  env "${repro_env[@]}" nice -n 19 "${repro_cmd[@]}"
fi

# Step 5: Verify each built flavor and pack deterministic .tar.zst distribution archives.
DSTACK_VERSION="$(grep -E '^DSTACK_VERSION=' "${DSTACK_SRC}/os/mkosi/versions.env" | head -n1 | cut -d= -f2- | tr -d '"')"
[ -n "$DSTACK_VERSION" ] || die "DSTACK_VERSION not found in os/mkosi/versions.env"

FLAVORS_JSON="{}"
SHA256SUMS_TMP="${WORK_DIR}/SHA256SUMS"
: > "$SHA256SUMS_TMP"

for flavor in "${FLAVORS[@]}"; do
  if [ "$flavor" = "dev" ]; then
    prefix="dstack-dev"
  else
    prefix="dstack"
  fi
  image_rel="out/${flavor}/${prefix}-${DSTACK_VERSION}"
  image_dir="${OUTPUT_ABS}/${image_rel}"
  [ -d "$image_dir" ] || die "missing built flavor image directory: ${image_dir}"
  [ -f "${image_dir}/digest.txt" ] || die "missing digest.txt in ${image_dir}"
  [ -f "${image_dir}/metadata.json" ] || die "missing metadata.json in ${image_dir}"

  os_image_hash="$(tr -d '[:space:]' < "${image_dir}/digest.txt" | tr '[:upper:]' '[:lower:]')"
  [[ "$os_image_hash" =~ ^[0-9a-f]{64}$ ]] || die "invalid digest.txt in ${image_dir}: ${os_image_hash}"

  if [ -f "${image_dir}/sha256sum.txt" ]; then
    (cd -- "$image_dir" && sha256sum -c --quiet sha256sum.txt)
  fi

  archive_name="fp-vm-image-v1-${flavor}-${os_image_hash:0:16}.tar.zst"
  tmp_archive="${WORK_DIR}/${archive_name}.tmp"
  tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner \
    --exclude='./disk.raw' --exclude='disk.raw' \
    -cf - -C "$image_dir" . \
    | zstd -3 --check -q -o "$tmp_archive"
  chmod 0644 "$tmp_archive"
  mv -f "$tmp_archive" "${OUTPUT_ABS}/${archive_name}"

  archive_sha256="$(sha256_file "${OUTPUT_ABS}/${archive_name}")"
  printf '%s  %s\n' "$archive_sha256" "$archive_name" >> "$SHA256SUMS_TMP"

  FLAVORS_JSON="$(jq \
    --arg f "$flavor" \
    --arg h "$os_image_hash" \
    --arg d "$image_rel" \
    --arg a "$archive_name" \
    --arg s "$archive_sha256" \
    '. + {($f): {os_image_hash: $h, image_dir: $d, archive: $a, archive_sha256: $s}}' \
    <<< "$FLAVORS_JSON")"
  log "packed ${archive_name} (os_image_hash=${os_image_hash}, archive_sha256=${archive_sha256})"
done

install -m 0644 "$SHA256SUMS_TMP" "${OUTPUT_ABS}/SHA256SUMS"

jq -n \
  --argjson version 1 \
  --arg source_commit "$SOURCE_COMMIT" \
  --arg dstack_rev "$DSTACK_COMMIT" \
  --arg dstack_version "$DSTACK_VERSION" \
  --arg overlay_commit "$OVERLAY_COMMIT" \
  --arg node_full_sha256 "$NODE_FULL_SHA256" \
  --arg cli_sha256 "$CLI_SHA256" \
  --argjson patches "$PATCH_MANIFEST_JSON" \
  --argjson flavors "$FLAVORS_JSON" \
  '{
    version: $version,
    source_commit: $source_commit,
    dstack_rev: $dstack_rev,
    dstack_version: $dstack_version,
    overlay_commit: $overlay_commit,
    binaries: {
      "node-full": { sha256: $node_full_sha256 },
      "cli": { sha256: $cli_sha256 }
    },
    patches: $patches,
    flavors: $flavors
  }' > "${WORK_DIR}/vm-image-manifest.json"
install -m 0644 "${WORK_DIR}/vm-image-manifest.json" "${OUTPUT_ABS}/vm-image-manifest.json"

log "done: ${OUTPUT_ABS}/vm-image-manifest.json"
