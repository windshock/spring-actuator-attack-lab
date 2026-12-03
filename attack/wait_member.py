#!/usr/bin/env python3
"""운영자용 대기: 게이트웨이의 서비스 ID 경로로 회원 서비스가 200 을 돌려줄 때까지 기다린다.

사용: python3 wait_member.py [초=300]
"""
import sys

sys.path.insert(0, "/attack")  # ConfigMap 으로 마운트되는 공용 헬퍼 위치

import labhttp as L  # noqa: E402

healthy = L.wait_healthy("module-svc-member/actuator/health",
                         timeout=int(sys.argv[1]) if len(sys.argv) > 1 else 300)
print("member healthy via gateway:", healthy)
sys.exit(0 if healthy else 1)
