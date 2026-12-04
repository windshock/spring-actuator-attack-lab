#!/usr/bin/env bash
# 운영자 조치: 공격 7단계(/actuator/refresh) 뒤 Eureka 에 DOWN 으로 남은 게이트웨이를 재시작한다.
#
# 7단계에서 게이트웨이 자체가 refresh 되면 Eureka 클라이언트가 다시 만들어진다. 이때 DOWN 상태로
# 등록된 뒤 UP 으로 바뀌지 않으면(최종 실행에서 그랬다) /actuator/health 가 503 이 되고 readiness
# 실패로 Service 에서 빠진다. 실제 공격에서는 운영자의 재시작이나 재배포가 필요한 지점이다.
# 게이트웨이가 정상이면 재시작하지 않는다.
#
# 재시작 전 후의 상태(pod 조건, 레지스트리, health)를 evidence/post-run-gateway/ 에 남긴다.
#
# 사용: scripts/reset_gateway.sh   (attacker 파드가 배포되어 있어야 한다. 상태 확인에 쓴다)
set -euo pipefail
source "$(dirname "$0")/common.sh"

OUT="$ROOT/evidence/post-run-gateway"
mkdir -p "$OUT"
conditions() {
  k get pod -l app=gateway -o jsonpath='{range .items[*]}{.metadata.name}{"\t"}{.status.podIP}{"\t"}{range .status.conditions[?(@.type=="Ready")]}{.status}{"\t"}{.lastTransitionTime}{end}{"\n"}{end}'
}
running_pod() { k get pod -l app=gateway --no-headers | awk '$3=="Running"{print $1; exit}'; }
state() { k exec deploy/attacker -- python3 /attack/service_state.py gateway "$(k get pod "$1" -o jsonpath='{.status.podIP}')"; }

conditions > "$OUT/pods-before.txt"
POD="$(running_pod)"
set +e
state "$POD" | tee "$OUT/state-before.txt"
RC=${PIPESTATUS[0]}
set -e
if [ "$RC" = 0 ]; then
  echo "게이트웨이가 정상이다. 재시작하지 않는다."
  exit 0
fi

echo "restarting $NS/gateway ..."
k rollout restart deploy/gateway
k rollout status deploy/gateway --timeout=420s
conditions > "$OUT/pods-after.txt"
state "$(running_pod)" | tee "$OUT/state-after.txt"
