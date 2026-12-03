#!/usr/bin/env bash
# 운영자 조치: 회원 서비스 파드를 재시작해 원래 설정(Eureka 주소)으로 되돌린다.
#
# 07 단계가 /actuator/env 로 eureka.client.serviceUrl.defaultZone 을 바꾸면, 회원 서비스는
# 레지스트리를 떠나 게이트웨이 경로가 404 이 된다. 실제 공격에서는 외부에서 되돌릴 수 없고
# 운영자의 조치(재배포·재시작·비밀값 교체)가 필요한 지점이다.
#
# 사용: scripts/reset_member.sh   (공격자 파드가 배포되어 있어야 한다. 경로 정상화 확인에 쓴다)
set -euo pipefail
source "$(dirname "$0")/common.sh"

echo "restarting $NS/module-svc-member ..."
k rollout restart deploy/module-svc-member
k rollout status deploy/module-svc-member --timeout=420s
k exec deploy/attacker -- python3 /attack/wait_member.py 300
