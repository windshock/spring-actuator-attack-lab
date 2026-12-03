#!/usr/bin/env bash
# attacker 파드의 /evidence 를 로컬 evidence/attacker/ 로 가져온다.
# 힙 덤프 파일(*.hprof)과 Nuclei 가 매칭 증거로 저장한 힙 덤프 응답(약 20MB)은 제외하고,
# 스크립트가 남긴 해시·추출 결과만 가져온다.
set -euo pipefail
source "$(dirname "$0")/common.sh"

OUT="$ROOT/evidence/attacker"
mkdir -p "$OUT"
k exec deploy/attacker -- tar -C /evidence --exclude='./heapdump/*' --exclude='./nuclei/sr/*heapdump*' -cf - . | tar -C "$OUT" -xf -
echo "saved to $OUT"
du -sh "$OUT"
find "$OUT" -type f -size +512k -exec ls -la {} \; | sed "s|$ROOT/||"
