#!/usr/bin/env python3
"""운영자용 점검: 서비스의 Eureka 등록 상태와 health 상태 코드를 찍는다.

7단계(env POST + refresh)에서 게이트웨이 자체에 /actuator/refresh 가 들어가면 Eureka 클라이언트가
다시 만들어진다. 이때 DOWN 상태로 등록된 뒤 UP 으로 바뀌지 않으면 /actuator/health 가 503 이 되고
readiness probe 가 실패해 Service 에서 빠진다(최종 실행에서 확인). scripts/experiment_refresh.sh 가
이 상태를 재현하는 실험이다.

공격자 pod 에서 돌지만 점검 요청은 공격 증거(requests.csv)에 기록하지 않는다.
출력: 레지스트리의 인스턴스별 상태, 게이트웨이 경로와 pod IP 경로로 얻은 /actuator/health 상태 코드.
종료 코드: 대상이 UP 으로 등록되어 있고 게이트웨이 경로 health 가 200 이면 0, 아니면 3.
         pod IP 를 준 경우 pod IP 경로 health 도 200 이어야 0 이다.

사용: python3 service_state.py <gateway|module-svc-member> [pod IP]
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
    target = sys.argv[1] if len(sys.argv) > 1 else "gateway"
    pod_ip = sys.argv[2] if len(sys.argv) > 2 else ""
    app_name = target.upper()
    prefix = "" if target == "gateway" else f"/{target}"
    print(f"checked at {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}")

    registered_up = False
    status, body = fetch(EUREKA, {"Accept": "application/json"})
    if status != 200:
        print(f"registry: query failed ({status}) {body[:200]!r}")
    else:
        apps = json.loads(body).get("applications", {}).get("application", [])
        for app in apps:
            for inst in app["instance"]:
                print(f"registry: {app['name']} {inst['instanceId']} status={inst['status']} ip={inst['ipAddr']}")
                registered_up = registered_up or (app["name"] == app_name and inst["status"] == "UP")
    if not registered_up:
        print(f"registry: no {app_name} instance with status UP")

    service_status, _ = fetch(f"{GATEWAY}{prefix}/actuator/health")
    print(f"health via gateway ({GATEWAY}{prefix}): {service_status}")
    healthy = registered_up and service_status == 200
    if pod_ip:
        pod_status, _ = fetch(f"http://{pod_ip}:8080/actuator/health")
        print(f"health via pod ({pod_ip}): {pod_status}")
        healthy = healthy and pod_status == 200
    print(f"{target} healthy: {healthy}")
    sys.exit(0 if healthy else 3)


if __name__ == "__main__":
    main()
