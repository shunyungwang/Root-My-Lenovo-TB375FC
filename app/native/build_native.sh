#!/bin/bash
# CVE-2026-98260 root tool — build app native library and launcher.
# Author: Shunyung Wang. Based on the MIT-licensed native build by woshigenm.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
APP=$(cd "$HERE/.." && pwd)
ROOT=$(cd "$APP/.." && pwd)
NDK=${ANDROID_NDK_HOME:-${ANDROID_SDK_ROOT:-${ANDROID_HOME:-$HOME/AppData/Local/Android/Sdk}}/ndk/29.0.14206865}
API=${API:-30}
HOST_TAG=${HOST_TAG:-windows-x86_64}
CC="$NDK/toolchains/llvm/prebuilt/$HOST_TAG/bin/aarch64-linux-android${API}-clang.cmd"
OUT=$APP/prebuilt/arm64
OBJ=$OUT/obj

if [ ! -x "$CC" ]; then
    CC="$NDK/toolchains/llvm/prebuilt/$HOST_TAG/bin/aarch64-linux-android${API}-clang"
fi
[ -x "$CC" ] || { echo "clang not found under $NDK" >&2; exit 1; }
mkdir -p "$OBJ"

CFLAGS="-O2 -g0 -fPIC -pthread -Wall -Wextra -Wno-unused-parameter -I$ROOT/src"

echo "CC cve98260.c"
"$CC" $CFLAGS -c "$HERE/cve98260.c" -o "$OBJ/cve98260.o"
echo "CC ko_patch.c"
"$CC" $CFLAGS -Dmain=ko_patch_cli -c "$HERE/ko_patch.c" -o "$OBJ/ko_patch.o"

echo "LD libmagicroot.so"
"$CC" -shared -pthread -Wl,-soname,libmagicroot.so -Wl,-z,max-page-size=16384 \
    -o "$OUT/libmagicroot.so" "$OBJ/cve98260.o" "$OBJ/ko_patch.o"

echo "CC magicroot"
"$CC" -O2 -g0 -fPIE -pie -pthread -Wall -Wextra \
    -Wl,-z,max-page-size=16384 \
    -o "$OUT/magicroot" "$HERE/launcher.c" -ldl

cp "$OUT/magicroot" "$APP/assets/magicroot"
chmod 755 "$OUT/magicroot" "$APP/assets/magicroot"
echo "built $OUT/libmagicroot.so and $OUT/magicroot"

# CVE-2026-99491 (wacom HID) exploit binary: static PIE, runs as the shell uid.
POC=$ROOT/poc/99491/src
[ -f "$POC/exp.c" ] || { echo "missing $POC/exp.c" >&2; exit 1; }
echo "CC ko_patch_99491.o"
"$CC" -O2 -g0 -fPIE -pthread -Wall -Wextra -Wno-unused-parameter -I"$ROOT/src" \
    -Dmain=ko_patch_cli -c "$HERE/ko_patch.c" -o "$OBJ/ko_patch_99491.o"
echo "LD cve99491"
"$CC" -O2 -g0 -fPIE -pie -static -pthread -Wall -Wextra -Wno-unused-parameter \
    -I"$POC" -I"$ROOT/src" \
    -o "$OUT/cve99491" "$POC/exp.c" "$POC/hold.c" "$POC/endgame_lenovo.c" \
    "$OBJ/ko_patch_99491.o"
cp "$OUT/cve99491" "$APP/assets/cve99491"
chmod 755 "$OUT/cve99491" "$APP/assets/cve99491"
echo "built $OUT/cve99491"
