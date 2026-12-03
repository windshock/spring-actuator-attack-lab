#!/usr/bin/env python3
"""정리용: 게이트웨이에 남은 라우트 중 기본 라우트(서비스 ID 자동 생성분)가 아닌 것을 지운다.

CVE-2022-22947 공격과 Nuclei 템플릿이 남긴 라우트를 치운다.

사용: python3 90_cleanup_routes.py
"""
import re
import sys

import labhttp as L

STAGE = "9-cleanup"
ROUTES = "actuator/gateway/routes"


def route_ids(payload):
    return sorted(set(re.findall(r'"route_id":"([^"]+)"', payload.decode("utf-8", "replace"))))


def main():
    L.log("=== 남은 라우트 정리 ===")
    _, payload = L.request("GET", L.url(ROUTES), stage=STAGE, note="list routes")
    ids = route_ids(payload)
    L.log(f"현재 라우트: {ids}")
    leftover = [rid for rid in ids if not rid.startswith("ReactiveCompositeDiscoveryClient_")]
    for rid in leftover:
        row, _ = L.request("DELETE", L.url(f"{ROUTES}/{rid}"), stage=STAGE, note="cleanup leftover route")
        L.log(f"DELETE {rid} -> {row['status']}")
    if leftover:
        L.request("POST", L.url("actuator/gateway/refresh"), stage=STAGE, note="refresh after cleanup")
    _, payload = L.request("GET", L.url(ROUTES), stage=STAGE, note="routes after cleanup")
    L.log(f"정리 후 라우트: {route_ids(payload)}")


if __name__ == "__main__":
    sys.exit(main())
