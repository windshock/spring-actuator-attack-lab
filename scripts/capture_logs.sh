#!/usr/bin/env bash
# 랩 서비스 컨테이너의 로그를 evidence/logs/<tag>/ 로 저장한다.
# kubectl 타임스탬프(RFC3339 나노초, UTC)를 줄 맨 앞에 붙인다.
# /actuator/shutdown 등으로 재시작된 컨테이너는 --previous 로 직전 컨테이너 로그도 받는다.
#
# 사용: scripts/capture_logs.sh [tag]   (기본 tag: final)
set -uo pipefail
source "$(dirname "$0")/common.sh"

TAG="${1:-final}"
OUT="$ROOT/evidence/logs/$TAG"
mkdir -p "$OUT"

for d in eureka-server gateway module-svc-member attacker; do
  if k logs "deploy/$d" --timestamps > "$OUT/$d.log" 2>/dev/null; then :; else
    echo "warn: could not read logs of $d"; rm -f "$OUT/$d.log"
  fi
  if k logs "deploy/$d" --previous --timestamps > "$OUT/$d.previous.log" 2>/dev/null; then :; else
    rm -f "$OUT/$d.previous.log"
  fi
done

k get pods -o wide > "$OUT/pods.txt" 2>/dev/null || true
echo "saved to $OUT"
wc -l "$OUT"/*.log | sed 's|'"$ROOT"'/||'
