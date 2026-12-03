#!/usr/bin/env bash
# Fetch the OFFICIAL MetaCubeX/mihomo core for OpenWrt packaging (1.6+).
#
# The package ships the official release binary, digest-verified against the
# GitHub release asset metadata:
#   amd64 -> mihomo-linux-amd64-compatible (GOAMD64=v1, no AVX2 requirement)
#   arm64 -> mihomo-linux-arm64            (GOARM64=v8.0)
# Both are CGO_ENABLED=0 static musl builds with `with_gvisor`, so they run on
# any OpenWrt/ImmortalWrt release without runtime dependencies.
#
# Optional local build (no network):
#   ./build-core.sh --build <output-dir>   build from a source tree instead.
#
# Usage:
#   ./build-core.sh [output-dir]            download official release
#   ./build-core.sh --build [src-dir] [out] compile from source (expert)
set -eu

REPO="MetaCubeX/mihomo"
DEF_OUT="./luci-app-flclash/root/usr/bin"

if [ "${1:-}" = "--build" ]; then
  shift
  SRC="${1:-./src/mihomo}"
  OUT="${2:-$DEF_OUT}"
  GO="${GO:-go}"

  if [ ! -f "$SRC/go.mod" ]; then
    echo "error: mihomo source not found at $SRC" >&2
    echo "run: git clone --depth 1 https://github.com/MetaCubeX/mihomo $SRC" >&2
    exit 1
  fi

  mkdir -p "$OUT"
  echo "== Go toolchain =="
  "$GO" version

  tag="$(cd "$SRC" && git describe --tags --always 2>/dev/null || echo dev)"
  echo "== building official mihomo: $tag =="
  # Instruction-set floor mirrors the release assets:
  #   x86_64 GOAMD64=v1 (J1900/N2840-era Atoms lack AVX2 and die with
  #   `Illegal instruction` on the default v3 build),
  #   arm64 GOARM64=v8.0, armv7 GOARM=7, mipsle GOMIPS=softfloat
  #   (MT7621 has no hardware FPU).
  # -trimpath + empty -buildid keep the ELF reproducible and leak nothing
  # about the build machine.
  build_one() {
    name="$1"; shift
    echo "-- building mihomo-$name --"
    (
      cd "$SRC"
      env CGO_ENABLED=0 GOOS=linux "$@" "$GO" build \
        -tags with_gvisor \
        -trimpath -buildvcs=false \
        -ldflags '-s -w -buildid= -X github.com/metacubex/mihomo/constant.Version='"$tag" \
        -o "$OUT/mihomo-$name" ./
    )
  }
  build_one arm64 GOARCH=arm64 GOARM64=v8.0
  build_one armv7 GOARCH=arm GOARM=7
  build_one x86_64 GOARCH=amd64 GOAMD64=v1
  build_one mipsle GOARCH=mipsle GOMIPS=softfloat

  echo "== artifacts =="
  ls -lh "$OUT"/mihomo-*
  exit 0
fi

OUT="${1:-$DEF_OUT}"

if ! command -v curl >/dev/null 2>&1; then
  echo "error: curl is required" >&2
  exit 1
fi

api="https://api.github.com/repos/$REPO/releases/latest"
echo "== resolving latest $REPO release =="
rel=$(curl -fsSL --retry 5 --retry-all-errors --max-time 120 "$api")
tag=$(printf '%s' "$rel" | python3 -c 'import json,sys; print(json.load(sys.stdin)["tag_name"])')
test -n "$tag" || { echo "cannot resolve latest release"; exit 1; }
echo "latest: $tag"

case "$(uname -m)" in
  x86_64)  prefix="mihomo-linux-amd64-compatible" ;;  # GOAMD64=v1
  aarch64) prefix="mihomo-linux-arm64" ;;             # GOARM64=v8.0
  armv7l|armv6l) prefix="mihomo-linux-armv7" ;;
  mips|mipsel) prefix="mihomo-linux-mipsle" ;;
  *) echo "unsupported host arch: $(uname -m)" >&2; exit 1 ;;
esac
asset="${prefix}-${tag}.gz"

url=$(printf '%s' "$rel" | python3 -c '
import json,sys
rel=json.load(sys.stdin)
name=sys.argv[1]
for a in rel.get("assets", []):
    if a["name"] == name:
        print(a["browser_download_url"])
        break
' "$asset")
digest=$(printf '%s' "$rel" | python3 -c '
import json,sys
rel=json.load(sys.stdin)
name=sys.argv[1]
for a in rel.get("assets", []):
    if a["name"] == name:
        print(a.get("digest") or "")
        break
' "$asset")
test -n "$url" || { echo "release asset $asset not found"; exit 1; }
echo "asset: $asset (digest: ${digest:-none})"

mkdir -p "$OUT"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

curl -fL --retry 5 --retry-all-errors --max-time 600 -o "$tmp/core.gz" "$url"
if [ -n "$digest" ]; then
  echo "${digest#sha256:}  $tmp/core.gz" | sha256sum -c -
else
  echo "warning: upstream published no digest; skipping checksum verification"
fi

gunzip -c "$tmp/core.gz" > "$OUT/mihomo"
chmod 0755 "$OUT/mihomo"
echo "== installed =="
ls -lh "$OUT/mihomo"
"$OUT/mihomo" -v 2>/dev/null | head -n 2 || true

# ---------------------------------------------------------------------------
# Official SagerNet/sing-box release (the default core since 1.9.0).
# The package ships both cores: a fresh install defaults to sing-box, and
# mihomo remains selectable for subscriptions that need it.
# ---------------------------------------------------------------------------
echo "== resolving latest SagerNet/sing-box release =="
sbrel=$(curl -fsSL --retry 5 --retry-all-errors --max-time 120 \
	"https://api.github.com/repos/SagerNet/sing-box/releases/latest") || {
	echo "warning: cannot resolve sing-box release; packaging mihomo only" >&2
	exit 0
}
sbtag=$(printf '%s' "$sbrel" | python3 -c 'import json,sys; print(json.load(sys.stdin)["tag_name"])')
sbver=${sbtag#v}
case "$(uname -m)" in
	x86_64)  SB_ARCH=amd64 ;;
	aarch64) SB_ARCH=arm64 ;;
	armv7l|armv6l) SB_ARCH=armv7 ;;
	mips|mipsel) SB_ARCH=mipsle ;;
	*) echo "warning: unsupported host arch $(uname -m) for sing-box" >&2; exit 0 ;;
esac
sbasset="sing-box-${sbver}-linux-${SB_ARCH}-musl.tar.gz"
sburl=$(printf '%s' "$sbrel" | python3 -c '
import json,sys
rel=json.load(sys.stdin)
name=sys.argv[1]
for a in rel.get("assets", []):
    if a["name"] == name:
        print(a["browser_download_url"])
        break
' "$sbasset")
sbdigest=$(printf '%s' "$sbrel" | python3 -c '
import json,sys
rel=json.load(sys.stdin)
name=sys.argv[1]
for a in rel.get("assets", []):
    if a["name"] == name:
        print(a.get("digest") or "")
        break
' "$sbasset")
if [ -z "$sburl" ]; then
	echo "warning: sing-box asset $sbasset not found; packaging mihomo only" >&2
	exit 0
fi
echo "sing-box: $sbtag ($sbasset)"
mkdir -p "$tmp/sb"
curl -fL --retry 5 --retry-all-errors --max-time 600 -o "$tmp/sb.tar.gz" "$sburl"
if [ -n "$sbdigest" ]; then
	echo "${sbdigest#sha256:}  $tmp/sb.tar.gz" | sha256sum -c - || {
		echo "error: sing-box digest mismatch" >&2
		exit 1
	}
else
	echo "warning: sing-box release published no digest; relying on HTTPS" >&2
fi
tar -xzf "$tmp/sb.tar.gz" -C "$tmp/sb"
found=$(find "$tmp/sb" -type f -name 'sing-box' | head -n1)
if [ -n "$found" ]; then
	cp "$found" "$OUT/sing-box"
	chmod 0755 "$OUT/sing-box"
	ls -lh "$OUT/sing-box"
	"$OUT/sing-box" version 2>/dev/null | head -n 2 || true
else
	echo "warning: sing-box binary missing from archive; packaging mihomo only" >&2
fi
