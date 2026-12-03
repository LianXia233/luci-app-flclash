#!/usr/bin/env bash
# Verify prebuilt cores are compatible with OpenWrt.
# Checks the packaged mihomo (official MetaCubeX build) plus any
# mihomo-* variants produced by build-core.sh --build.
# Usage: ./verify-core.sh [binary-dir]
set -eu

DIR="${1:-./luci-app-flclash/root/usr/bin}"
FAIL=0

check() {
  label="$1"; shift
  if "$@" >/dev/null 2>&1; then
    echo "  PASS  $label"
  else
    echo "  FAIL  $label"
    FAIL=1
  fi
}

echo "== OpenWrt master / SNAPSHOT compatibility =="

for f in "$DIR"/mihomo "$DIR"/mihomo-*; do
  [ -e "$f" ] || continue
  echo "-- $(basename "$f") --"
  file "$f"

  check "ELF executable" sh -c "file '$f' | grep -q 'ELF'"
  check "statically linked" sh -c "! file '$f' | grep -q 'dynamically linked'"
  check "stripped (no symbols)" sh -c "file '$f' | grep -q 'stripped'"

  case "$(basename "$f")" in
    *arm64*) check "ARM aarch64" sh -c "file '$f' | grep -q 'ARM aarch64'" ;;
    *armv7*) check "ARM EABI5" sh -c "file '$f' | grep -q 'ARM, EABI5'" ;;
    *x86_64*|*amd64*) check "x86-64" sh -c "file '$f' | grep -q 'x86-64'" ;;
    *mipsle*) check "MIPS little-endian" sh -c "file '$f' | grep -qi 'MIPS.*LSB'" ;;
    mihomo) echo "  INFO  arch asserted by the CI matrix gate (single-arch staging)" ;;
  esac

  if command -v readelf >/dev/null 2>&1; then
    check "no INTERP segment" sh -c "! readelf -l '$f' 2>/dev/null | grep -q INTERP"
    check "no NEEDED libs" sh -c "! readelf -d '$f' 2>/dev/null | grep -q NEEDED"
  fi

  if command -v go >/dev/null 2>&1; then
    printf '  INFO  '
    go version -m "$f" 2>/dev/null | grep -E 'go1\.|tags=' | head -4 | tr '\n' ' '
    echo
  fi
done

for f in "$DIR"/sing-box; do
  [ -e "$f" ] || continue
  echo "-- $(basename "$f") --"
  file "$f"
  check "ELF executable" sh -c "file '$f' | grep -q 'ELF'"
  check "statically linked" sh -c "! file '$f' | grep -q 'dynamically linked'"
  check "stripped (no symbols)" sh -c "file '$f' | grep -q 'stripped'"
  if command -v readelf >/dev/null 2>&1; then
    check "no INTERP segment" sh -c "! readelf -l '$f' 2>/dev/null | grep -q INTERP"
    check "no NEEDED libs" sh -c "! readelf -d '$f' 2>/dev/null | grep -q NEEDED"
  fi
  check "runs (version)" sh -c "'$f' version | grep -q 'sing-box version'"
done

echo
if [ "$FAIL" -eq 0 ]; then
  echo "RESULT: all checks passed"
else
  echo "RESULT: some checks failed"
  exit 1
fi
