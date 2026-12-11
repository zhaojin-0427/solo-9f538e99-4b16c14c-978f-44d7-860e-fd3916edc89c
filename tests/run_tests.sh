#!/usr/bin/env bash
# 端到端测试入口。用法: tests/run_tests.sh [输出目录]
# 默认输出目录: $SOLO_CHECK_OUTPUT_DIR；单独执行时用 mktemp -d /tmp/solo-check.XXXXXXXX
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="${1:-${SOLO_CHECK_OUTPUT_DIR:-}}"
if [ -z "${OUT}" ]; then
  OUT="$(mktemp -d /tmp/solo-check.XXXXXXXX)"
fi
mkdir -p "${OUT}"
echo "测试输出目录: ${OUT}"
python3 "${HERE}/test_service.py" --out "${OUT}"
