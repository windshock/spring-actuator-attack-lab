#!/usr/bin/env python3
"""1단계 - 탐색.

외부에 노출된 것으로 알려진 경로(actuator, api-docs, swagger-ui, 서비스 ID 경로)에
대량의 요청을 보내 응답 코드로 존재 여부를 가린다. 마지막 라운드는 브라우저 User-Agent 로
같은 경로를 한 번 더 돌아, UA 만으로는 탐지되지 않는 경우도 함께 남긴다.

사용: python3 01_scan.py [라운드 수=3]
"""
import random
import sys
import time

import labhttp as L

STAGE = "1-scan"
PATHS = [
    # 원문에 열거된 경로
    "/actuator", "/actuator/", "/actuator/info",
    "/v2/api-docs", "/v3/api-docs", "/swagger-ui.html",
    "/module-svc-member/actuator/", "/module-svc-member/actuator",
    # Spring Boot 1.x 기본 경로와 구형 스펙 경로
    "/env", "/health", "/info", "/metrics", "/trace", "/dump", "/mappings", "/beans", "/jolokia", "/api-docs",
    # Spring Boot 2.x actuator
    "/actuator/env", "/actuator/health", "/actuator/heapdump", "/actuator/threaddump", "/actuator/mappings",
    "/actuator/beans", "/actuator/configprops", "/actuator/loggers", "/actuator/jolokia",
    "/actuator/gateway", "/actuator/gateway/routes", "/actuator/refresh", "/actuator/shutdown",
    # API 명세·UI
    "/swagger-ui/index.html", "/swagger-resources", "/swagger-resources/configuration/ui", "/doc.html",
    # 서비스 ID 자동 라우트로 추정되는 경로
    "/gateway/actuator/", "/module-svc-member/",
    "/module-svc-order/actuator/env", "/eureka-server/actuator/env",
    # 존재하지 않는 경로 (404 기준선)
    "/lab-does-not-exist-1", "/lab-does-not-exist-2", "/lab-does-not-exist-3",
]


def main():
    rounds = int(sys.argv[1]) if len(sys.argv) > 1 else 3
    L.log(f"=== 1단계 탐색: 경로 {len(PATHS)}개 × 스캐너 UA {rounds}라운드 + 브라우저 UA 1라운드 ===")
    seen = {path: [] for path in PATHS}

    for rnd in range(1, rounds + 1):
        for path in PATHS:
            row, _ = L.request("GET", L.url(path), ua=L.UA_SCANNER, stage=STAGE, note=f"round{rnd}")
            seen[path].append(row["status"])
            time.sleep(random.uniform(0.05, 0.2))

    for path in PATHS:
        row, _ = L.request("GET", L.url(path), ua=L.UA_BROWSER, stage=f"{STAGE}-browser-ua", note="browser UA")
        seen[path].append(row["status"])
        time.sleep(random.uniform(0.05, 0.2))

    print()
    L.log("응답이 있었던(2xx/3xx) 경로:")
    for path, codes in seen.items():
        if any(200 <= (code or 0) < 400 for code in codes):
            print(f"  {path:<48} {codes}")
    not_found = sum(1 for codes in seen.values() for code in codes if code == 404)
    total = sum(len(codes) for codes in seen.values())
    L.log(f"총 {total}건 중 404 {not_found}건 (존재하지 않는 경로의 실제 노출 확인 완료)")


if __name__ == "__main__":
    main()
