#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [ -f "$ROOT/.env.mailtrap" ]; then
  set -a
  # shellcheck disable=SC1091
  source "$ROOT/.env.mailtrap"
  set +a
fi

if [ ! -x "$ROOT/bin/test_mailtrap" ]; then
  gprbuild -p -j0 -P "$ROOT/smtp_tests.gpr"
fi

exec "$ROOT/bin/test_mailtrap" "$@"
