#!/usr/bin/env python3
"""랩 공격 스크립트 공용 HTTP 헬퍼 (표준 라이브러리만 사용).

attacker 파드 안에서 실행한다. 외부 공격자를 재현하므로 대상은 게이트웨이 하나로 제한하고,
회원 서비스는 게이트웨이의 서비스 ID 경로(/module-svc-member/...)로만 접근한다.
보낸 요청은 모두 EVIDENCE/requests.csv 에 남겨 서버 쪽 로그와 대조할 수 있게 한다.
"""
import csv
import hashlib
import http.client
import json
import os
import socket
import sys
import time
import urllib.parse

GATEWAY = os.environ.get("LAB_GATEWAY", "http://gateway:8080").rstrip("/")
EVIDENCE = os.environ.get("EVIDENCE", "/evidence")
# 랩 대상이 아닌 호스트는 거부한다. 로컬 테스트는 LAB_ALLOW_HOSTS=127.0.0.1 로 지정한다.
ALLOWED_HOSTS = {h.strip() for h in os.environ.get("LAB_ALLOW_HOSTS", "gateway").split(",") if h.strip()}

UA_SCANNER = "spring-actuator-lab-scanner/1.0 (+lab-only; python-urllib)"
UA_BROWSER = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")

CSV_FIELDS = ["ts", "stage", "method", "host", "path", "status", "resp_bytes", "elapsed_ms",
              "ua", "note", "error", "content_type"]


def now_iso(timestamp=None):
    timestamp = time.time() if timestamp is None else timestamp
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(timestamp)) + f".{int(timestamp * 1000) % 1000:03d}Z"


def log(message):
    print(f"[{now_iso()}] {message}", flush=True)


def pod_ip():
    return socket.gethostbyname(socket.gethostname())


def url(path):
    return GATEWAY + "/" + path.lstrip("/")


def _guard(target):
    host = urllib.parse.urlsplit(target).hostname or ""
    if host not in ALLOWED_HOSTS:
        sys.exit(f"[refuse] 랩 대상이 아닙니다: {host} ({target}). LAB_ALLOW_HOSTS 를 확인하세요.")


def _record(row):
    path_csv = os.path.join(EVIDENCE, "requests.csv")
    os.makedirs(EVIDENCE, exist_ok=True)
    new = not os.path.exists(path_csv)
    with open(path_csv, "a", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_FIELDS)
        if new:
            writer.writeheader()
        writer.writerow({key: row.get(key, "") for key in CSV_FIELDS})
    where = f"{row['status']}" if row["status"] != "" else "ERR"
    note = f"  # {row['note']}" if row["note"] else ""
    log(f"{row['stage']:<18} {row['method']:<4} {row['path']:<62} -> {where} {row['resp_bytes']:>10} B "
        f"{row['elapsed_ms']:>6} ms{note}{(' !! ' + row['error']) if row['error'] else ''}")


def request(method, target, body=None, *, ua=UA_SCANNER, stage="", note="", headers=None,
            stream_to=None, timeout=180):
    """요청 1건을 보내고 (요약 dict, 응답 본문 bytes) 를 돌려준다. stream_to 가 있으면 본문을 파일로 쓴다."""
    _guard(target)
    parts = urllib.parse.urlsplit(target)
    path = parts.path + (("?" + parts.query) if parts.query else "")
    send_headers = {"User-Agent": ua, "Accept": "*/*", "Connection": "close"}
    data = None
    if body is not None:
        data = body if isinstance(body, (bytes, bytearray)) else json.dumps(body).encode()
        send_headers.setdefault("Content-Type", "application/json")
        send_headers["Content-Length"] = str(len(data))
    if headers:
        send_headers.update(headers)

    started = time.time()
    row = {"ts": now_iso(started), "stage": stage, "method": method, "host": parts.hostname, "path": path,
           "status": "", "resp_bytes": 0, "elapsed_ms": 0, "ua": ua, "note": note, "error": "",
           "content_type": ""}
    payload = b""
    connection = http.client.HTTPConnection(parts.hostname, parts.port or 80, timeout=timeout)
    try:
        connection.request(method, path, body=data, headers=send_headers)
        response = connection.getresponse()
        row["status"] = response.status
        row["content_type"] = (response.getheader("Content-Type") or "").split(";")[0].strip()
        if stream_to:
            digest, size = hashlib.sha256(), 0
            os.makedirs(os.path.dirname(stream_to), exist_ok=True)
            with open(stream_to, "wb") as handle:
                while True:
                    chunk = response.read(1 << 16)
                    if not chunk:
                        break
                    handle.write(chunk)
                    digest.update(chunk)
                    size += len(chunk)
            row["resp_bytes"], row["sha256"] = size, digest.hexdigest()
        else:
            payload = response.read()
            row["resp_bytes"] = len(payload)
    except Exception as exc:  # 연결 끊김 등 네트워크 오류도 기록으로 남긴다
        row["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        connection.close()
    row["elapsed_ms"] = int((time.time() - started) * 1000)
    _record(row)
    return row, payload


def save(name, data):
    """응답 본문 등을 EVIDENCE/<name> 으로 저장한다."""
    path = os.path.join(EVIDENCE, name)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as handle:
        handle.write(data if isinstance(data, bytes) else json.dumps(data, ensure_ascii=False, indent=2).encode())
    return path


def as_json(payload):
    try:
        return json.loads(payload) if payload else None
    except ValueError:
        return None


def wait_healthy(path, timeout=180):
    """게이트웨이 경로가 200 을 돌려줄 때까지 기다린다."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        row, _ = request("GET", url(path), stage="wait", note="health wait", timeout=10)
        if row["status"] == 200:
            return True
        time.sleep(5)
    return False
