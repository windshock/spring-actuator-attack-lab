#!/usr/bin/env python3
"""추가 실험용: 대상 서비스에 /actuator/refresh 를 보내면서 pod IP 로 /actuator/health 를 짧게 계속 호출한다.

scripts/experiment_refresh.sh 가 공격자 pod 안에서 호출한다. 게이트웨이는 refresh 응답 직후 수십
밀리초 안에 Eureka 에 DOWN 으로 등록되는데, 그 순간 어느 health 구성요소가 DOWN 인지 잡기 위해
health 를 20ms 간격으로 찍는다. 공격 증거(requests.csv)에는 기록하지 않는다.

사용: python3 refresh_probe.py <prefix> <pod IP> [빠른 관찰 초=8]
  prefix: 게이트웨이면 빈 문자열, 서비스 ID 접두면 "/module-svc-member"
"""
import json
import sys
import threading
import time
import urllib.error
import urllib.request

GATEWAY = "http://gateway:8080"
POLL_INTERVAL = 0.02


def fetch(url, data=None, headers=None, timeout=60):
    """상태 코드(실패 시 None), 본문, 끝난 시각을 돌려준다."""
    try:
        with urllib.request.urlopen(urllib.request.Request(url, data=data, headers=headers or {}), timeout=timeout) as r:
            return r.status, r.read(), time.time()
    except urllib.error.HTTPError as e:
        return e.code, e.read(), time.time()
    except OSError as e:
        return None, str(e).encode(), time.time()


def main():
    prefix = sys.argv[1] if len(sys.argv) > 1 else ""
    pod_ip = sys.argv[2] if len(sys.argv) > 2 else ""
    fast = float(sys.argv[3]) if len(sys.argv) > 3 else 8.0
    health_url = f"http://{pod_ip}:8080/actuator/health"
    samples = []  # (시각, 상태 코드, 최상위 status, UP 이 아닌 구성요소 {이름: 상태})
    stop = threading.Event()

    def poll():
        while not stop.is_set():
            start = time.time()
            code, body, end = fetch(health_url, timeout=5)
            try:
                doc = json.loads(body)
                comps = {k: v.get("status") for k, v in doc.get("components", {}).items()}
                samples.append((end, code, doc.get("status"), {k: v for k, v in comps.items() if v != "UP"}))
            except ValueError:
                samples.append((end, code, None, {"_body": body[:60].decode(errors="replace")}))
            time.sleep(max(0.0, POLL_INTERVAL - (time.time() - start)))

    thread = threading.Thread(target=poll, daemon=True)
    thread.start()
    time.sleep(1.0)
    # WebFlux 의 /actuator/refresh 는 Content-Type 없이 보내면 415 로 거절한다. 본문이 없어도 JSON 으로 보낸다.
    trigger_url = f"{GATEWAY}{prefix}/actuator/refresh"
    code, body, answered = fetch(trigger_url, data=b"", headers={"Content-Type": "application/json"})
    print(f"POST {trigger_url} {code} {body[:200]!r}")
    time.sleep(fast)
    stop.set()
    thread.join()

    before = [s for s in samples if s[0] < answered]
    after = [s for s in samples if s[0] >= answered]
    print(f"health polls: {len(before)} during refresh, {len(after)} in {fast:g}s after the response")

    # refresh 응답 이전(리프레시 진행 중)에 UP 이 아닌 구성요소가 찍힌 표본
    bad_before = [s for s in before if s[3]]
    print(f"during refresh: non-UP component samples = {len(bad_before)}")
    for s in bad_before[:10]:
        print(f"  {s[0] - answered:+.3f}s  {s[1]}  {s[3]}")

    # 응답 이후: 최상위 상태가 바뀌는 지점과 그때의 구성요소
    changes = []
    for s in after:
        if not changes or changes[-1][1] != s[2]:
            changes.append((s, s[2]))
    print("after response: top-level status changes (time, code, status, non-UP components)")
    for s, status in changes[:12]:
        print(f"  {s[0] - answered:+.3f}s  {s[1]}  {status}  {s[3]}")
    eureka_down = next((s for s in after if s[3].get("eureka") == "DOWN"), None)
    print(f"eureka component DOWN first seen: "
          f"{('%.3fs after response' % (eureka_down[0] - answered)) if eureka_down else 'not within the window'}")
    others = sorted({k for s in after for k in s[3] if k != "eureka"})
    print(f"non-UP components other than eureka after response: {others or 'none'}")


if __name__ == "__main__":
    main()
