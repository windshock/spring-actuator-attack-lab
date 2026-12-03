#!/usr/bin/env python3
"""캡처한 서버 로그에서 요청 타임라인을 뽑는다.

입력  evidence/logs/<tag>/*.log         kubectl logs --timestamps 로 받은 컨테이너 로그
      evidence/attacker/requests.csv    attacker 파드가 보낸 요청 기록 (공격자 쪽 기록)
      evidence/attacker/nuclei/*.txt    Nuclei 실행 시각
출력  evidence/timeline.csv             서버가 기록한 요청 전부 (서비스·로그 출처·단계 라벨)
      evidence/stage_summary.md         단계별 요약 (건수, 상태 코드, 응답 바이트, 상위 경로, 애플리케이션 로그 흔적)

단계 라벨은 attacker 쪽 기록과 메서드·경로·시각(±5초)으로 대조해 붙인다. 대조되지 않으면
User-Agent(Nuclei, kube-probe)나 시각 창으로 판단한다.

사용: python3 collect/timeline.py [tag=final] [--previous]
"""
import csv
import os
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SERVICES = ("gateway", "module-svc-member", "eureka-server")
MATCH_WINDOW_SECONDS = 5.0

KUBE_TS = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d+Z) (.*)$")
BOOT = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{3}) +(\w{5}) +(\d+) --- \[ *([^\]]+)\] +(\S+) *: ?(.*)$")
AUDIT = re.compile(r'^remote=(\S+) xff="([^"]*)" method=(\S+) uri="([^"]*)" status=(\S+) '
                   r'reqBytes=(\S+) respBytes=(\S+) ua="(.*)" ms=(\d+)$')
# Reactor Netty 1.0.32 기본 access log:
#   10.233.69.1 - - [03/Dec/2026:06:51:04 +0000] "GET /actuator/health HTTP/1.1" 200 829 7
#   remote - user [datetime] "method uri protocol" status bytes ms
NETTY = re.compile(r'^(\S+) - (\S+) \[([^\]]+)\] "(\S+) (\S+) (\S+)" (\d{3}) (\S+) (\d+)$')
# Tomcat AccessLogValve: %h %l %u %t "%r" %s %b "UA" "Referer" %D xff=%{X-Forwarded-For}i
TOMCAT = re.compile(r'^(\S+) - (\S+) - \[([^\]]+)\] "(\S+) (\S+)(?: (\S+))?" (\d{3}) (\S+) '
                    r'"((?:[^"\\]|\\.)*)" "((?:[^"\\]|\\.)*)" (\d+) xff=(\S*)$')

# 애플리케이션 로그(접속 로그 제외) 중 공격 흔적으로 볼 만한 줄
APP_TRACE = [
    ("시작", re.compile(r"Started \w+Application in")),
    ("종료", re.compile(r"Commencing graceful shutdown|Shutting down ExecutorService|Closing .*ApplicationContext")),
    ("Eureka 통신 실패", re.compile(r"fetchRegistry failed|Was unable to refresh its cache|register failed|"
                                r"Request execution error|DiscoveryClient_.*: .*error|Connection refused")),
    ("refresh 로 바뀐 설정", re.compile(r"Refresh keys changed")),
    ("라우트 갱신", re.compile(r"RouteDefinitionLocator|RefreshRoutesEvent|Fetching routes")),
    ("로깅 설정 변경", re.compile(r"Logback|logback|Logging system")),
]


def to_epoch(text, fmt):
    return datetime.strptime(text, fmt).replace(tzinfo=timezone.utc).timestamp()


def load_attacker_rows():
    """attacker 쪽 요청 기록: (epoch, method, path, stage) 목록. 대조용이므로 wait 단계는 제외한다."""
    path = os.path.join(ROOT, "evidence", "attacker", "requests.csv")
    rows = []
    if not os.path.exists(path):
        return rows
    with open(path, newline="") as handle:
        for row in csv.DictReader(handle):
            if row["stage"] == "wait":
                continue
            rows.append((to_epoch(row["ts"], "%Y-%m-%dT%H:%M:%S.%fZ"), row["method"], row["path"], row["stage"]))
    rows.sort()
    return rows


def load_nuclei_window():
    base = os.path.join(ROOT, "evidence", "attacker", "nuclei")
    try:
        with open(os.path.join(base, "start.txt")) as handle:
            start = to_epoch(handle.read().strip(), "%Y-%m-%dT%H:%M:%SZ")
        with open(os.path.join(base, "end.txt")) as handle:
            end = to_epoch(handle.read().strip(), "%Y-%m-%dT%H:%M:%SZ")
        return start, end
    except (OSError, ValueError):
        return None


def label(record, attacker_rows, nuclei_window):
    """요청 기록 하나에 단계 라벨을 붙인다."""
    candidates = [row for row in attacker_rows if row[1] == record["method"] and row[2] == record["path"]
                  and abs(row[0] - record["ts"]) <= MATCH_WINDOW_SECONDS]
    if candidates:
        row = min(candidates, key=lambda item: abs(item[0] - record["ts"]))
        return row[3]
    ua = record["ua"]
    if "Nuclei" in ua or (nuclei_window and nuclei_window[0] - 1 <= record["ts"] <= nuclei_window[1] + 1):
        return "1-scan-nuclei"
    if ua.startswith("kube-probe") or record["remote"] == "127.0.0.1":
        return "probe"
    return "internal"


def parse_line(service, filename, line, records, app_lines):
    match = KUBE_TS.match(line)
    if not match:
        return
    kube_ts, body = match.groups()
    try:
        ts = to_epoch(kube_ts, "%Y-%m-%dT%H:%M:%S.%fZ")
    except ValueError:
        return
    boot = BOOT.match(body)
    if not boot:
        return
    app_ts, level, logger, message = boot.group(1), boot.group(2), boot.group(4), boot.group(6)
    if logger == "AUDIT":
        audit = AUDIT.match(message)
        if audit:
            records.append({"ts": ts, "service": service, "source": "audit", "remote": audit.group(1),
                            "xff": audit.group(2), "method": audit.group(3), "path": audit.group(4),
                            "status": audit.group(5), "bytes": audit.group(7), "ua": audit.group(8),
                            "ms": audit.group(9), "message": message})
        return
    if logger == "reactor.netty.http.server.AccessLog":
        netty = NETTY.match(message)
        if netty:
            records.append({"ts": ts, "service": service, "source": "netty-access", "remote": netty.group(1),
                            "xff": "", "method": netty.group(4), "path": netty.group(5), "status": netty.group(7),
                            "bytes": netty.group(8), "ua": "", "ms": netty.group(9), "message": message})
        return
    app_lines.append((service, app_ts, level, logger, message))


def parse_tomcat_access(service, line, records):
    """Tomcat access log 는 Spring Boot 로그 형식이 아니라 컨테이너 stdout 에 바로 찍힌다."""
    match = KUBE_TS.match(line)
    if not match:
        return
    kube_ts, body = match.groups()
    tomcat = TOMCAT.match(body)
    if not tomcat:
        return
    try:
        ts = to_epoch(kube_ts, "%Y-%m-%dT%H:%M:%S.%fZ")
    except ValueError:
        return
    request = tomcat.group(4)
    method, _, path = request.partition(" ")
    records.append({"ts": ts, "service": service, "source": "tomcat-access", "remote": tomcat.group(1),
                    "xff": tomcat.group(11), "method": method, "path": path, "status": tomcat.group(7),
                    "bytes": tomcat.group(8), "ua": tomcat.group(9), "ms": tomcat.group(10), "message": body})


def load(tag, with_previous):
    records, app_lines = [], []
    for service in SERVICES:
        names = [f"{service}.log"] + ([f"{service}.previous.log"] if with_previous else [])
        for name in names:
            path = os.path.join(ROOT, "evidence", "logs", tag, name)
            if not os.path.exists(path):
                continue
            with open(path, errors="replace") as handle:
                for line in handle:
                    line = line.rstrip("\n")
                    if service == "module-svc-member":
                        parse_tomcat_access(service, line, records)
                    parse_line(service, name, line, records, app_lines)
    records.sort(key=lambda item: item["ts"])
    return records, app_lines


def write_csv(records):
    fields = ["ts", "service", "source", "stage", "remote", "xff", "method", "path", "status", "bytes", "ua", "ms"]
    out = os.path.join(ROOT, "evidence", "timeline.csv")
    with open(out, "w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        for record in records:
            row = dict(record)
            row["ts"] = datetime.fromtimestamp(record["ts"], timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
            writer.writerow(row)
    return out


def status_class(status):
    return f"{status[0]}xx" if status and status[0].isdigit() else "err"


def to_int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def summarize(records, app_lines):
    by_stage = defaultdict(list)
    for record in records:
        by_stage[record["stage"]].append(record)
    order = sorted(by_stage, key=lambda stage: min(item["ts"] for item in by_stage[stage]))

    lines = ["# 단계별 요청 요약 (서버 로그 기준)", "",
             "서버가 기록한 접속 요청을 attacker 쪽 요청 기록과 대조해 단계별로 묶은 것이다.", "",
             "| 단계 | 건수 | 게이트웨이 | 회원 서비스 | 상태 코드 | 응답 바이트 합계 | 최대 응답 1건 |", "|---|---|---|---|---|---|---|"]
    for stage in order:
        items = by_stage[stage]
        statuses = Counter(item["status"] for item in items)
        total = sum(to_int(item["bytes"]) for item in items if item["source"] in ("netty-access", "tomcat-access"))
        biggest = max((to_int(item["bytes"]) for item in items), default=0)
        lines.append(f"| `{stage}` | {len(items)} | {sum(1 for i in items if i['service'] == 'gateway')} | "
                     f"{sum(1 for i in items if i['service'] == 'module-svc-member')} | "
                     f"{dict(sorted(statuses.items()))} | {total:,} | {biggest:,} |")
    lines.append("")

    for stage in order:
        items = by_stage[stage]
        # 같은 요청이 접속 로그 두 곳(Reactor Netty access log + AUDIT, Tomcat access log + AUDIT)에
        # 각각 남으므로 경로 집계는 access log 쪽만 쓴다.
        access = [item for item in items if item["source"] in ("netty-access", "tomcat-access")]
        if not access:
            access = items
        lines.append(f"## `{stage}`")
        lines.append("")
        paths = Counter((item["service"], item["method"], item["path"]) for item in access)
        lines.append(f"- 요청 {len(access)}건, 서비스·경로 조합 {len(paths)}가지, 클라이언트 IP {sorted(set(item['remote'] for item in access))}")
        for (service, method, path), count in paths.most_common(60):
            statuses = sorted(set(item["status"] for item in access
                                  if item["method"] == method and item["path"] == path))
            lines.append(f"  - `{method} {path}` ({service}) ×{count} → {','.join(statuses)}")
        uas = Counter(item["ua"] for item in access if item["ua"])
        if uas:
            lines.append("- User-Agent:")
            for ua, count in uas.most_common(8):
                lines.append(f"  - `{ua}` ×{count}")
        lines.append("")

    lines.append("## 애플리케이션 로그에 남은 흔적 (접속 로그 제외)")
    lines.append("")
    for title, pattern in APP_TRACE:
        hits = [(service, ts, level, logger, message) for service, ts, level, logger, message in app_lines
                if pattern.search(message)]
        if not hits:
            continue
        lines.append(f"### {title} — {len(hits)}건")
        lines.append("")
        for service, ts, level, logger, message in hits[:40]:
            lines.append(f"    {ts} {level} [{service}] {logger[:40]} : {message[:220]}")
        lines.append("")
    return "\n".join(lines) + "\n"


def main(argv):
    tag = "final"
    with_previous = "--previous" in argv
    for arg in argv[1:]:
        if arg.startswith("tag="):
            tag = arg.split("=", 1)[1]
    records, app_lines = load(tag, with_previous)
    if not records:
        sys.exit(f"기록된 접속 요청이 없습니다: evidence/logs/{tag}/")

    attacker_rows = load_attacker_rows()
    nuclei_window = load_nuclei_window()
    for record in records:
        record["stage"] = label(record, attacker_rows, nuclei_window)

    csv_path = write_csv(records)
    md_path = os.path.join(ROOT, "evidence", "stage_summary.md")
    with open(md_path, "w") as handle:
        handle.write(summarize(records, app_lines))
    stages = Counter(record["stage"] for record in records)
    print(f"records={len(records)} app_lines={len(app_lines)}")
    print(f"stages={dict(stages)}")
    print(f"wrote {os.path.relpath(csv_path, ROOT)}, {os.path.relpath(md_path, ROOT)}")


if __name__ == "__main__":
    main(sys.argv)
