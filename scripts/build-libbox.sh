#!/usr/bin/env bash
# Builds libbox.aar (sing-box as an Android library) for Vex, from the sing-box source tarball.
# Mirrors sing-box's own cmd/internal/build_libbox and Makefile `lib_install`, with Vex's tags,
# arm64 only and API 29. Runs in Git Bash on Windows.
#
# Usage: bash build-libbox.sh
# Every path below can be overridden with an environment variable of the same name.
set -euo pipefail

VERSION=1.14.10
GOMOBILE_VERSION=v0.1.13
SOURCE_SHA256=c7c296e8fd4dea034a05faf1e6b745bf7fb3575558fdf8c76924e9113a8b7056
TAGS=with_gvisor,with_quic,with_wireguard,with_utls,with_clash_api,badlinkname,tfogo_checklinkname0
ANDROID_API=29
NDK_VERSION=28.0.13004108

BASE="${BASE:-$(cd "$(dirname "$0")/.." && pwd -W)/.android-dl}"
OUT="${OUT:-$BASE/out}"
SOURCE_TARBALL="${SOURCE_TARBALL:-$BASE/singbox/sing-box-$VERSION.tar.gz}"
[ -n "${ANDROID_HOME:-}" ] || { echo "ERROR: set ANDROID_HOME" >&2; exit 1; }
# sing-box needs JDK 17.
JDK17="${JDK17:-C:/Program Files/Microsoft/jdk-17.0.20.101-hotspot}"

export ANDROID_HOME
export ANDROID_NDK_HOME="$ANDROID_HOME/ndk/$NDK_VERSION"
export JAVA_HOME="$JDK17"

# Ignore local Go settings so that checksums are always verified.
export GOENV=off GOFLAGS= GOTOOLCHAIN=local
export GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org
export GOPATH="${VEX_GOPATH:-$BASE/gopath}"
export GOMODCACHE="$GOPATH/pkg/mod"
export GOCACHE="${VEX_GOCACHE:-$BASE/go-build}"
export GOTMPDIR="$BASE/build/tmp" TMP="$BASE/build/tmp" TEMP="$BASE/build/tmp" TMPDIR="$BASE/build/tmp"
PATH="$(cygpath -u "$JAVA_HOME")/bin:$(cygpath -u "$GOPATH")/bin:$PATH"
export PATH

die() { echo "ERROR: $*" >&2; exit 1; }

[ -f "$ANDROID_NDK_HOME/source.properties" ] || die "NDK $NDK_VERSION not found in $ANDROID_HOME/ndk"
[ -x "$JAVA_HOME/bin/javac.exe" ] || die "JDK 17 not found at $JAVA_HOME (set JDK17)"
mkdir -p "$BASE/build/tmp" "$OUT"

echo "== source"
echo "$SOURCE_SHA256 *$SOURCE_TARBALL" | sha256sum -c - || die "source tarball checksum mismatch"
SRC="$BASE/build/sing-box-$VERSION"
rm -rf "$SRC"
tar xzf "$(cygpath -u "$SOURCE_TARBALL")" -C "$(cygpath -u "$BASE/build")"

echo "== gomobile $GOMOBILE_VERSION"
go install "github.com/sagernet/gomobile/cmd/gomobile@$GOMOBILE_VERSION"
go install "github.com/sagernet/gomobile/cmd/gobind@$GOMOBILE_VERSION"

echo "== modules from GitHub"
# Fetched from GitHub where the Go proxy is blocked. The hash must match go.sum.
GITHUB_MODULE=github.com/klauspost/compress
cd "$SRC"
GITHUB_VERSION="$(go list -m -f '{{.Version}}' "$GITHUB_MODULE")"
WANT="$(tr -d '\r' < go.sum | awk -v m="$GITHUB_MODULE" -v v="$GITHUB_VERSION" '$1 == m && $2 == v { print $3 }')"
[ -n "$WANT" ] || die "$GITHUB_MODULE $GITHUB_VERSION is not in go.sum"
GOPROXY=direct go mod download "$GITHUB_MODULE@$GITHUB_VERSION" || die "$GITHUB_MODULE: download or checksum failed"
GOT="$(tr -d '\r\n' < "$(cygpath -u "$GOMODCACHE")/cache/download/$GITHUB_MODULE/@v/$GITHUB_VERSION.ziphash")"
[ "$GOT" = "$WANT" ] || die "$GITHUB_MODULE hash is $GOT, go.sum has $WANT"
echo "$GITHUB_MODULE $GITHUB_VERSION $GOT"

echo "== bind"
# The version is passed by hand: sing-box reads it from git, and a tarball has no git history.
LDFLAGS="-X github.com/sagernet/sing-box/constant.Version=$VERSION"
LDFLAGS="$LDFLAGS -X runtime.godebugDefault=multipathtcp=0,tlssha1=1 -checklinkname=0 -s -w -buildid="
rm -f "$OUT/libbox.aar" "$OUT/libbox-sources.jar"
cd "$SRC"
gomobile bind -v \
  -o "$OUT/libbox.aar" \
  -target android/arm64 \
  -androidapi "$ANDROID_API" \
  -javapkg=io.nekohasekai \
  -libname=box \
  -trimpath -buildvcs=false \
  -ldflags "$LDFLAGS" \
  -tags "$TAGS" \
  ./experimental/libbox

echo "== verify"
CHECK="$BASE/build/aar-check"
rm -rf "$CHECK"; mkdir -p "$CHECK"
unzip -q "$OUT/libbox.aar" -d "$CHECK"
ABIS="$(ls "$CHECK/jni")"
[ "$ABIS" = "arm64-v8a" ] || die "unexpected ABIs in the AAR: $ABIS"
READELF="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/windows-x86_64/bin/llvm-readelf.exe"
for so in "$CHECK"/jni/arm64-v8a/*.so; do
  aligns="$("$READELF" -lW "$so" | tr -d '\r' | awk '$1 == "LOAD" { print $NF }')"
  [ -n "$aligns" ] || die "no LOAD segments found in $so"
  for a in $aligns; do
    [ $((a)) -ge 16384 ] || die "$(basename "$so") has a LOAD segment aligned to $a, needs 0x4000"
  done
  echo "$(basename "$so"): LOAD alignment $(echo $aligns)"
done
(cd "$OUT" && sha256sum libbox.aar | tee libbox.aar.sha256)
echo "OK: $OUT/libbox.aar"
