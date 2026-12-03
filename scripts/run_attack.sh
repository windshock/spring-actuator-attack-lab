#!/usr/bin/env bash
# 문서의 1~5단계를 공격자 순서대로 실행한다. 클러스터 밖(Mac)에서 돌며, 공격은 attacker 파드 안에서 일어난다.
#
#   01 탐색(경로 대량 요청) → 02 탐색(Nuclei) → 03 정보수집 → 04 탈취(heapdump)
#   → 05 RCE(CVE-2022-22947) → 06 내부 서비스 호출 → 07 RCE 체인(env+refresh)
#   → [운영자] 회원 서비스 재시작 → 08 jolokia/loggers/shutdown → 90 남은 라우트 정리
#
# 07 은 회원 서비스를 Eureka 레지스트리에서 이탈시킨다(게이트웨이 경로가 404 이 된다).
# 실제 공격자는 되돌리지 않는다. 랩을 계속 쓰려면 운영자가 파드를 재시작해야 한다.
# 08 의 shutdown 으로 회원 서비스 컨테이너가 한 번 더 재시작된다.
# 07 의 게이트웨이 refresh 로 게이트웨이가 Eureka 에 DOWN 으로 남을 수 있다(health 503, readiness 실패).
# 끝난 뒤 scripts/reset_gateway.sh 가 상태를 확인하고 필요하면 재시작한다.
#
# 파드가 재시작되면 이전 컨테이너의 로그는 kubectl logs --previous 로 한 세대만 남는다.
# 그래서 단계마다 서버 로그 스냅샷을 찍는다(evidence/logs/snap-NN/). 재시작 직전의 것은 pre-reset,
# 마지막 것은 final 로 따로 남긴다. collect/timeline.py 가 이 둘을 합친다.
#
# 사용: scripts/run_attack.sh [시작 단계=01]
#       예) scripts/run_attack.sh        # 01 부터 끝까지
#           scripts/run_attack.sh 08     # 08 부터
set -euo pipefail
source "$(dirname "$0")/common.sh"

START="${1:-01}"

stage() {
  local tag="$1"; shift
  printf '\n===== [%s] %s  %s UTC =====\n' "$tag" "$*" "$(date -u +%H:%M:%S)"
  mkdir -p "$ROOT/evidence/attack-output"
  k exec deploy/attacker -- "$@" 2>&1 | tee "$ROOT/evidence/attack-output/$tag.log"
  "$ROOT/scripts/capture_logs.sh" "snap-$tag" >/dev/null
}
later() { [[ "$START" < "$1" || "$START" == "$1" ]]; }   # 시작 단계보다 뒤 단계인가 (01..90 문자열 비교)

if later 01; then
  # 증거를 비운다. Nuclei 바이너리(/tool)는 그대로 둔다.
  k exec deploy/attacker -- sh -c 'rm -rf /evidence/* /tmp/wait_member.py'
  rm -rf "$ROOT/evidence/attacker" "$ROOT/evidence/logs" "$ROOT/evidence/attack-output"
  rm -f "$ROOT/evidence/timeline.csv" "$ROOT/evidence/stage_summary.md"
fi

later 01 && stage 01 python3 /attack/01_scan.py
later 02 && stage 02 sh /attack/02_nuclei.sh
later 03 && stage 03 python3 /attack/03_recon.py
later 04 && stage 04 python3 /attack/04_heapdump.py
later 05 && stage 05 python3 /attack/05_rce_gateway.py
later 06 && stage 06 python3 /attack/06_internal_service.py
later 07 && stage 07 python3 /attack/07_rce_env_chain.py

if later 07; then
  printf '\n===== [운영자] 회원 서비스 재시작 =====\n'
  "$ROOT/scripts/capture_logs.sh" pre-reset >/dev/null     # 재시작 전 로그(01~07)를 보존한다
  "$ROOT/scripts/reset_member.sh"
fi

later 08 && stage 08 python3 /attack/08_jolokia_loggers_shutdown.py --shutdown
if later 08; then
  printf '\n===== [운영자] shutdown 으로 재시작된 회원 서비스 정상화 대기 =====\n'
  k exec deploy/attacker -- python3 /attack/wait_member.py 300
fi
later 90 && stage 90 python3 /attack/90_cleanup_routes.py

"$ROOT/scripts/capture_logs.sh" final >/dev/null
if later 07; then
  printf '\n===== [운영자] 게이트웨이 상태 확인(refresh 로 Eureka DOWN 등록 시 재시작) =====\n'
  "$ROOT/scripts/reset_gateway.sh"
fi
"$ROOT/scripts/pull_evidence.sh"
printf '\n===== 공격 종료 %s UTC =====\n' "$(date -u +%H:%M:%S)"
