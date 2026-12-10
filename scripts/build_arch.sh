#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

usage() {
  echo "Usage: $0 <x86_64|aarch64|armhf> [--test]" >&2
  exit 2
}

if [ $# -lt 1 ] || [ $# -gt 2 ]; then
  usage
fi

ARCH="$1"
RUN_TESTS=0
if [ $# -eq 2 ]; then
  if [ "$2" = "--test" ]; then
    RUN_TESTS=1
  else
    usage
  fi
fi

if [ "$ARCH" = "x86_64" ]; then
  gprbuild -p -j0 -P smtp_client.gpr
  gprbuild -p -j0 -P smtp_examples.gpr
  gprbuild -p -j0 -P smtp_tests.gpr
  file bin/send_mail
  if [ "$RUN_TESTS" -eq 1 ]; then
    python3 tests/run_tests.py
    ./tests/run_mailtrap_test.sh --tls-check
  fi
  exit 0
fi

EXTRA_GPR_FLAGS=()
case "$ARCH" in
  aarch64)
    TRIPLET="aarch64-linux-gnu"
    GPR_TARGET="aarch64-linux"
    SUBDIR="aarch64"
    QEMU_CMD="qemu-aarch64 -L /usr/${TRIPLET}"
    ;;
  armhf)
    TRIPLET="arm-linux-gnueabihf"
    GPR_TARGET="armhf-linux"
    SUBDIR="armhf"
    QEMU_CMD="qemu-arm -L /usr/${TRIPLET}"
    EXTRA_GPR_FLAGS=("-XSPARKTLSCRYPTO_U128=emulated")
    ;;
  *)
    usage
    ;;
esac

GCC_CROSS="$(command -v "${TRIPLET}-gcc-16" || command -v "${TRIPLET}-gcc" || true)"
if [ -z "$GCC_CROSS" ]; then
  echo "Error: cross-compiler for ${TRIPLET} not found (install gnat-16-${TRIPLET})." >&2
  exit 1
fi

GCC_VER="$("$GCC_CROSS" -dumpversion | cut -d. -f1)"
SUFFIX=""
if [[ "$GCC_CROSS" == *"-16" ]]; then
  SUFFIX="-16"
fi

TOOLCHAIN_DIR="${ROOT}/obj/${SUBDIR}/toolchain"
CGPR="${ROOT}/obj/${SUBDIR}/config.cgpr"

rm -rf "$TOOLCHAIN_DIR"
mkdir -p "${TOOLCHAIN_DIR}/bin" "${TOOLCHAIN_DIR}/lib/gcc/${TRIPLET}"

for tool in gcc gnat gnatbind gnatlink gnatls gnatmake; do
  ln -sf "/usr/bin/${TRIPLET}-${tool}${SUFFIX}" "${TOOLCHAIN_DIR}/bin/${tool}"
done
for tool in ar ranlib ld; do
  ln -sf "/usr/bin/${TRIPLET}-${tool}" "${TOOLCHAIN_DIR}/bin/${tool}"
done

if [ -d "/usr/lib/gcc-cross/${TRIPLET}/${GCC_VER}" ]; then
  ln -sf "/usr/lib/gcc-cross/${TRIPLET}/${GCC_VER}" "${TOOLCHAIN_DIR}/lib/gcc/${TRIPLET}/${GCC_VER}"
elif [ -d "/usr/lib/gcc/${TRIPLET}/${GCC_VER}" ]; then
  ln -sf "/usr/lib/gcc/${TRIPLET}/${GCC_VER}" "${TOOLCHAIN_DIR}/lib/gcc/${TRIPLET}/${GCC_VER}"
else
  echo "Error: Ada runtime directory for ${TRIPLET} GCC ${GCC_VER} not found." >&2
  exit 1
fi

if [ "$ARCH" = "armhf" ]; then
  OSCONS="${TOOLCHAIN_DIR}/lib/gcc/${TRIPLET}/${GCC_VER}/adainclude/s-oscons.ads"
  if [ -f "$OSCONS" ] && grep -qE "SIZEOF_tv_sec\s*:\s*constant\s*:=\s*8;" "$OSCONS"; then
    EXTRA_GPR_FLAGS+=("-XSMTP_TIME64_WRAP=enabled")
  fi
fi

export PATH="${TOOLCHAIN_DIR}/bin:${PATH}"

gprconfig --batch --target="${GPR_TARGET}" --config=Ada -o "$CGPR"

gprbuild --subdirs="$SUBDIR" --config="$CGPR" "${EXTRA_GPR_FLAGS[@]}" -p -j0 -P smtp_client.gpr
gprbuild --subdirs="$SUBDIR" --config="$CGPR" "${EXTRA_GPR_FLAGS[@]}" -p -j0 -P smtp_examples.gpr
gprbuild --subdirs="$SUBDIR" --config="$CGPR" "${EXTRA_GPR_FLAGS[@]}" -p -j0 -P smtp_tests.gpr

file "bin/${SUBDIR}/send_mail"

if [ "$RUN_TESTS" -eq 1 ]; then
  python3 tests/run_tests.py --bin "bin/${SUBDIR}/test_smtp" --runner "$QEMU_CMD"
  $QEMU_CMD "./bin/${SUBDIR}/test_mailtrap" --tls-check
fi
