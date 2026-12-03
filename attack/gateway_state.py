#!/usr/bin/env python3
"""운영자용 점검: 게이트웨이의 Eureka 등록 상태와 health 상태 코드를 찍는다.

7단계(env POST + refresh)에서 게이트웨이 자체에 /actuator/refresh 가 들어가면 Eureka 클라이언트가
다시 만들어진다. 이때 DOWN 상태로 등록된 뒤 UP 으로 바뀌지 않으면 /actuator/health 가 503 이 되고
readiness probe 가 실패해 Service 에서 빠진다(최종 실행에서 확인).

공격자 pod 에서 돌지만 점검 요청은 공격 증거(requests.csv)에 기록하지 않는다.
출력: 레지스트리의 인스턴스별 상태, Service 경로와 pod IP 경로로 얻은 /actuator/health 상태 코드.
종료 코드: 게이트웨이가 UP 으로 등록되어 있고 Service 경로 health 가 200 이면 0, 아니면 3.

사용: python3 gateway_state.py [게이트웨이 pod IP]
"""
import json
import sys
import time
import urllib.error
import urllib.request

EUREKA = "http://eureka-server:8761/eureka/apps"
GATEWAY = "http://gateway:8080"


def fetch(url, headers=None, timeout=10):
    """상태 코드(실패 시 None)와 본문(실패 사유)을 돌려준다."""
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=headers or {}), timeout=timeout) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
    except OSError as e:
        return None, str(e).encode()


def main():
    pod_ip = sys.argv[1] if len(sys.argv) > 1 else ""
    print(f"checked at {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}")

    gateway_up = False
    status, body = fetch(EUREKA, {"Accept": "application/json"})
    if status != 200:
        print(f"registry: query failed ({status}) {body[:200]!r}")
    else:
        apps = json.loads(body).get("applications", {}).get("application", [])
        for app in apps:
            for inst in app["instance"]:
                print(f"registry: {app['name']} {inst['instanceId']} status={inst['status']} ip={inst['ipAddr']}")
                gateway_up = gateway_up or (app["name"] == "GATEWAY" and inst["status"] == "UP")
    if not gateway_up:
        print("registry: no GATEWAY instance with status UP")

    healthy = False
    targets = [("service", GATEWAY)]
    if pod_ip:
        targets.append(("pod", f"http://{pod_ip}:8080"))
    for label, base in targets:
        status, _ = fetch(f"{base}/actuator/health")
        print(f"health via {label} ({base}): {status}")
        healthy = healthy or (label == "service" and status == 200)

    print("gateway healthy:", healthy and gateway_up)
    sys.exit(0 if healthy and gateway_up else 3)


if __name__ == "__main__":
    main()
