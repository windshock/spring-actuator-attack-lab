#!/usr/bin/env bash
# 추가 실험: 대상 서비스에 /actuator/refresh 한 번을 보낸 뒤 Eureka 등록·health·Ready 변화를 관찰한다.
#
# 2026-12-03 최종 실행에서 게이트웨이 자체의 refresh 뒤 Eureka 등록이 DOWN 으로 남아 readiness 가 실패했다
# (docs/log-patterns.md 4.5). 매번 일어나는지, 회원 서비스도 그런지 확인하는 실험이다.
# 공격 흐름(scripts/run_attack.sh)에는 넣지 않았다. 07단계가 게이트웨이에 같은 요청을 이미 보낸다.
#
# 기록은 evidence/refresh-experiment/<대상>-<UTC 시각>/ 에 남는다. 관찰이 끝난 뒤 정상이 아니면
# 운영자가 scripts/reset_gateway.sh(또는 reset_member.sh) 으로 복구한다. 이 스크립트는 복구하지 않는다.
#
# 사용: scripts/experiment_refresh.sh <gateway|module-svc-member> [관찰 초=90]
set -euo pipefail
source "$(dirname "$0")/common.sh"

TARGET="${1:?usage: experiment_refresh.sh <gateway|module-svc-member> [seconds]}"
SECS="${2:-90}"
case "$TARGET" in
  gateway) PREFIX="" ;;
  module-svc-member) PREFIX="/$TARGET" ;;
  *) echo "unknown target: $TARGET"; exit 2 ;;
esac

OUT="$ROOT/evidence/refresh-experiment/$TARGET-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$OUT"
LOG="$OUT/observation.txt"

pod() { k get pod -l app="$TARGET" --no-headers | awk '$3=="Running"{print $1; exit}'; }
ready() { k get pod -l app="$TARGET" --no-headers | awk '{print $1, $2, $3}' | tr '\n' ';'; }
observe() {  # 한 줄: 시각, pod READY/STATUS, 레지스트리와 health 상태
  local p status
  p="$(pod)"
  status="$(k exec deploy/attacker -- python3 /attack/service_state.py "$TARGET" \
            "$(k get pod "$p" -o jsonpath='{.status.podIP}')" 2>&1 | tr '\n' ' ' || true)"
  printf '%s  %s  %s\n' "$(date -u +%H:%M:%S)" "$(ready)" "$status"
}

{
  echo "target=$TARGET prefix=$PREFIX observe=${SECS}s"
  echo "--- before"
  observe
} > "$LOG" 2>&1
START="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
# 요청은 attack/refresh_probe.py 가 보낸다. 응답 뒤 8초 동안 pod IP 로 health 를 20ms 간격으로 찍어
# 어느 구성요소가 DOWN 인지 본다.
POD="$(pod)"
POD_IP="$(k get pod "$POD" -o jsonpath='{.status.podIP}')"
{
  echo "--- trigger at $START (fast health polling on pod $POD_IP)"
  k exec deploy/attacker -- python3 /attack/refresh_probe.py "$PREFIX" "$POD_IP" 8
  echo "--- observe (UTC, pod NAME READY STATUS, registry + health)"
  END=$(( $(date +%s) + SECS ))
  while [ "$(date +%s)" -lt "$END" ]; do
    observe
    sleep 5
  done
} >> "$LOG" 2>&1 || true

k logs deploy/"$TARGET" --since-time="$START" | grep -v -E 'AUDIT|AccessLog|kube-probe' > "$OUT/app-log-after-trigger.log" || true
cat "$LOG"
echo "saved to $OUT"
