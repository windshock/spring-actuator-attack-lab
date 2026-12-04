#!/usr/bin/env python3
"""캡처한 서버 로그에서 요청 타임라인을 뽑고 단계별 요약을 만든다.

입력  evidence/logs/<tag>/*.log         kubectl logs --timestamps 로 받은 컨테이너 로그. 태그 여러 개를 합친다
      evidence/attacker/requests.csv    attacker 파드가 보낸 요청 기록 (공격자 쪽 기록)
      evidence/attacker/nuclei/*.txt    Nuclei 실행 시작·종료 시각
출력  evidence/timeline.csv             서버가 기록한 접속 요청 전부 (서비스·로그 출처·단계 라벨)
      evidence/stage_summary.md         단계별 요약 (건수·속도·상태 코드·응답 바이트·경로·UA·애플리케이션 로그 흔적)

서버에는 같은 요청이 두 곳에 남는다.
  gateway          Reactor Netty access log + AUDIT(WebFilter)
  module-svc-member Tomcat access log + AUDIT(Filter)
건수·바이트는 access log 쪽으로 세고, UA·XFF 는 AUDIT 쪽에서 읽는다.

단계 라벨은 attacker 쪽 기록과 메서드·경로·시각(±5초)으로 대조해 붙인다. 회원 서비스 쪽에는
게이트웨이가 서비스 ID 접두(/module-svc-member)를 떼고 전달하므로 접두를 붙여 대조한다.
대조되지 않으면 Nuclei 실행 창, kubelet probe, 기타로 나눈다.

사용: python3 collect/timeline.py [tags=pre-reset,final]
"""
import csv
import os
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOGS = os.path.join(ROOT, "evidence", "logs")
ATTACK_CSV = os.path.join(ROOT, "evidence", "attacker", "requests.csv")
NUCLEI_DIR = os.path.join(ROOT, "evidence", "attacker", "nuclei")
OUT_CSV = os.path.join(ROOT, "evidence", "timeline.csv")
OUT_MD = os.path.join(ROOT, "evidence", "stage_summary.md")

SERVICES = ("gateway", "module-svc-member", "eureka-server")
SERVICE_PREFIX = {"module-svc-member": "/module-svc-member", "gateway": "/gateway"}
MATCH_WINDOW_SECONDS = 5.0
DEFAULT_TAGS = "pre-reset,final"
LEGIT_EUREKA = "http://eureka-server:8761/eureka/"
ACCESS_SOURCES = ("netty-access", "tomcat-access")
STAGE_TITLES = {
    "1-scan": "1단계 탐색 — 경로 대량 요청 (스크립트)",
    "1-scan-browser-ua": "1단계 탐색 — 같은 경로를 브라우저 UA 로 재요청",
    "1-scan-nuclei": "1단계 탐색 — 실제 스캐너 Nuclei",
    "2-recon": "2단계 정보 수집",
    "3-heapdump": "3단계 탈취 — heapdump",
    "4-rce-cve-2022-22947": "4단계 RCE — CVE-2022-22947",
    "5-internal-service": "5단계 내부 서비스 호출",
    "4-env-refresh-chain": "4단계 RCE 체인 — env POST + refresh",
    "4-jolokia-loggers-shutdown": "4단계 — jolokia·loggers",
    "4-shutdown": "4단계 — shutdown",
    "9-cleanup": "정리 — 남은 라우트 삭제",
    "operator-wait": "운영자 조치 (회원 서비스 재시작·정상화 대기)",
    "probe": "kubelet readiness probe (공격과 무관)",
    "other": "기타 (어느 단계에도 대조되지 않음)",
    "aftermath": "단계 사이·뒤에 남은 요청 (공격 여파 포함)",
}

# kubectl logs --timestamps 접두. 수집한 쪽 로커 시간대 오프셋이 붙는다(Z 가 아닐 수 있다).
KUBE_TS = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d+(?:Z|[+-]\d\d:\d\d)) (.*)$")
BOOT = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{3}) +(\w{3,5}) +(\d+) --- \[ *([^\]]+)\] +(\S+) *: ?(.*)$")
AUDIT = re.compile(r'^remote=(\S+) xff="([^"]*)" method=(\S+) uri="([^"]*)" status=(\S+) '
                   r'reqBytes=(\S+) respBytes=(\S+) ua="(.*)" ms=(\d+)$')
# Reactor Netty 1.0.32 기본 access log: remote - user [datetime] "method uri protocol" status bytes ms
NETTY = re.compile(r'^(\S+) - (\S+) \[([^\]]+)\] "(\S+) (\S+) (\S+)" (\d{3}) (\S+) (\d+)$')
# Tomcat AccessLogValve: %h %l %u %t "%r" %s %b "UA" "Referer" %D xff=%{X-Forwarded-For}i
#   10.233.69.80 - - [03/Dec/2026:09:17:03 +0000] "POST /actuator/shutdown HTTP/1.1" 200 35 "UA" "-" 3 xff=10.233.69.79
TOMCAT = re.compile(r'^(\S+) - - \[([^\]]+)\] "(\S+) (\S+)(?: (\S+))?" (\d{3}) (\S+) '
                    r'"((?:[^"\\]|\\.)*)" "((?:[^"\\]|\\.)*)" (\d+) xff=(\S*)$')

# 애플리케이션 로그(접속 로그 제외)에서 공격과 관련해 볼 만한 줄. (제목, 정규식)
APP_TRACE = [
    ("애플리케이션 시작", re.compile(r"Started \w+Application in")),
    ("Eureka 클라이언트 내림(refresh 와 shutdown 공통)",
     re.compile(r"Shutting down DiscoveryClient \.\.\.|^Unregistering \.\.\.|Completed shut down of DiscoveryClient")),
    ("Eureka 클라이언트 재초기화(refresh 의 흔적)",
     re.compile(r"Setting initial instance status as|Resolving eureka endpoints via configuration")),
    ("웹 컨테이너 종료(shutdown 의 흔적)", re.compile(r"Stopping service \[Tomcat\]")),
    ("Eureka 통신 실패",
     re.compile(r"Request execution failure with status code 404|Request execution failed with message|"
                r"Request execution error|was unable to send heartbeat|registration failed|"
                r"fetchRegistry failed|was unable to refresh its cache|Connection refused")),
]
EXTERNAL_URL = re.compile(r"serviceUrl='([^']+)'|request for \"(http://[^\"]+)\"")


def utc(ts):
    return datetime.fromtimestamp(ts, timezone.utc)


def fmt(ts, pattern="%H:%M:%S"):
    return utc(ts).strftime(pattern)


def to_int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def tomcat_time(text):
    """Tomcat %t 형식('03/Dec/2026:09:44:01 +0000')을 epoch 초로. 못 바꾸면 None."""
    try:
        return datetime.strptime(text, "%d/%b/%Y:%H:%M:%S %z").timestamp()
    except ValueError:
        return None


# ───────────── 입력 ─────────────

def load_attacker_rows():
    """attacker 쪽 요청 기록: (epoch, method, path, stage)."""
    rows = []
    if not os.path.exists(ATTACK_CSV):
        return rows
    with open(ATTACK_CSV, newline="") as handle:
        for row in csv.DictReader(handle):
            try:
                ts = datetime.fromisoformat(row["ts"]).timestamp()
            except ValueError:
                continue
            stage = "operator-wait" if row["stage"] == "wait" else row["stage"]
            rows.append((ts, row["method"], row["path"], stage))
    rows.sort()
    return rows


def load_nuclei_window():
    try:
        with open(os.path.join(NUCLEI_DIR, "start.txt")) as handle:
            start = datetime.fromisoformat(handle.read().strip().replace("Z", "+00:00")).timestamp()
        with open(os.path.join(NUCLEI_DIR, "end.txt")) as handle:
            end = datetime.fromisoformat(handle.read().strip().replace("Z", "+00:00")).timestamp()
        return start, end
    except (OSError, ValueError):
        return None


# 애플리케이션 로그 줄 뒤에 이어지는 스택 트레이스 계열 줄: 'at ...', 'Caused by ...', '... N more',
# 예외 클래스로 시작하는 첫 줄(예: com.x.Exception: ...). 빈 줄은 아래에서 따로 건너뛴다.
STACK = re.compile(r"^(Caused by |\s+at |\t\.\.\. \d+ more|[\w.$]+(?:Exception|Error)(?::|\s|$))")


def load(tags):
    """태그별 캡처를 합친다. 같은 줄(서비스·kubectl 시각·내용)은 한 번만 센다.

    스택 트레이스 줄('at ...', 'Caused by ...')은 같은 파일에서 바로 앞에 오는 애플리케이션 로그 줄에
    귀속시켜 그 줄의 stack 으로 센다.
    """
    records, app_lines, stack_lines = {}, {}, set()
    for tag in tags:
        for service in SERVICES:
            for name in (f"{service}.log", f"{service}.previous.log"):
                path = os.path.join(LOGS, tag, name)
                if not os.path.exists(path):
                    continue
                last_app_key = None
                with open(path, errors="replace") as handle:
                    for raw in handle:
                        match = KUBE_TS.match(raw.rstrip("\n"))
                        if not match:
                            continue
                        kube_ts, body = match.groups()
                        if not body.strip():
                            continue
                        if STACK.match(body):
                            if last_app_key is not None:
                                stack_lines.add((last_app_key, kube_ts, body))
                            continue
                        kind, obj = parse_line(service, kube_ts, body)
                        if kind == "record":
                            records[(service, kube_ts, body)] = obj
                        elif kind == "app":
                            key = (service, kube_ts, body)
                            if key not in app_lines:
                                app_lines[key] = obj
                            last_app_key = key
    for parent, _, _ in stack_lines:
        if parent in app_lines:
            app_lines[parent]["stack"] += 1
    return (sorted(records.values(), key=lambda item: item["ts"]),
            sorted(app_lines.values(), key=lambda item: item["ts"]))


def parse_line(service, kube_ts, body):
    """로그 줄 한 개를 분류한다. ("record"|"app"|None, 객체) 를 돌려준다."""
    try:
        ts = datetime.fromisoformat(kube_ts).timestamp()
    except ValueError:
        return None, None

    if service == "module-svc-member":
        tomcat = TOMCAT.match(body)
        if tomcat:
            return "record", {
                # Tomcat AccessLogValve 는 줄을 모아서 한꺼번에 쓴다. 그래서 kubectl 이 붙이는 시각은
                # 요청 시각이 아니라 flush 시각이다. 대조에는 줄 안의 애플리케이션 시각(%t, 초 단위)을 쓴다.
                "ts": tomcat_time(tomcat.group(2)) or ts, "kube_ts": ts,
                "service": service, "source": "tomcat-access", "remote": tomcat.group(1),
                "method": tomcat.group(3), "path": tomcat.group(4), "status": tomcat.group(6),
                "bytes": tomcat.group(7), "ua": tomcat.group(8), "ms": tomcat.group(10),
                "xff": tomcat.group(11)}

    boot = BOOT.match(body)
    if not boot:
        return None, None
    app_ts, level, _pid, _thread, logger, message = boot.groups()
    if logger == "AUDIT":
        audit = AUDIT.match(message)
        if audit:
            return "record", {
                "ts": ts, "service": service, "source": "audit", "remote": audit.group(1),
                "xff": audit.group(2), "method": audit.group(3), "path": audit.group(4),
                "status": audit.group(5), "bytes": audit.group(7), "ua": audit.group(8), "ms": audit.group(9)}
        return None, None
    if logger == "reactor.netty.http.server.AccessLog":
        netty = NETTY.match(message)
        if netty:
            return "record", {
                "ts": ts, "service": service, "source": "netty-access", "remote": netty.group(1),
                "xff": "", "method": netty.group(4), "path": netty.group(5), "status": netty.group(7),
                "bytes": netty.group(8), "ua": "", "ms": netty.group(9)}
        return None, None
    return "app", {
        "ts": ts, "service": service, "app_ts": app_ts, "level": level, "logger": logger,
        "message": message, "stack": 0}


# ───────────── 라벨 ─────────────

def enrich(records):
    """access log 기록에 같은 요청의 AUDIT 줄에서 UA·XFF 를 채운다.

    게이트웨이의 Reactor Netty access log 에는 UA 가 없다. 두 로그는 같은 요청을 거의 같은 시각에
    남기므로 서비스·메서드·경로가 같고 1.5초 안에 있는 AUDIT 줄을 짝으로 삼는다.
    """
    audits = defaultdict(list)
    for record in records:
        if record["source"] == "audit":
            audits[(record["service"], record["method"], record["path"])].append(record)
    paired = unpaired = 0
    for record in records:
        if record["source"] not in ACCESS_SOURCES or record["ua"]:
            continue
        best = None
        for audit in audits.get((record["service"], record["method"], record["path"]), ()):
            gap = abs(audit["ts"] - record["ts"])
            if gap <= 1.5 and (best is None or gap < abs(best["ts"] - record["ts"])):
                best = audit
        if best:
            record["ua"], record["xff"] = best["ua"], best["xff"]
            paired += 1
        else:
            unpaired += 1
    return paired, unpaired

def path_matches(record, attacker_path):
    if attacker_path == record["path"]:
        return True
    prefix = SERVICE_PREFIX.get(record["service"])
    return bool(prefix) and attacker_path == prefix + record["path"]


def label(record, attacker_rows, nuclei_window):
    """접속 요청 하나에 단계 라벨을 붙인다."""
    # Nuclei 는 자체 기록이 없고 UA 도 브라우저 흉내라 실행 창으로 판단한다. 창이 시작되면
    # 직전 단계와 같은 경로를 요청해도 Nuclei 로 본다(창을 먼저 본다).
    if nuclei_window and nuclei_window[0] - 0.5 <= record["ts"] <= nuclei_window[1] + 0.5:
        if is_probe(record):
            return "probe"
        return "1-scan-nuclei"
    # probe 는 공격자가 health 를 부른 단계와 경로·시각이 같을 수 있어 먼저 가른다.
    if is_probe(record):
        return "probe"
    candidates = [row for row in attacker_rows
                  if row[1] == record["method"] and path_matches(record, row[2])
                  and abs(row[0] - record["ts"]) <= MATCH_WINDOW_SECONDS]
    if candidates:
        return min(candidates, key=lambda item: abs(item[0] - record["ts"]))[3]
    return "other"


def is_probe(record):
    return record["ua"].startswith("kube-probe") or record["remote"] == "127.0.0.1"


# ───────────── 출력 ─────────────

def write_csv(records):
    fields = ["ts", "service", "source", "stage", "remote", "xff", "method", "path", "status", "bytes", "ua", "ms"]
    with open(OUT_CSV, "w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        for record in records:
            row = dict(record)
            row["ts"] = fmt(record["ts"], "%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
            writer.writerow(row)


def status_class(status):
    return f"{status[0]}xx" if status and status[0].isdigit() else "err"


def peak_rate(items):
    """10초 버킷에서 가장 많았던 요청 수."""
    buckets = Counter(int(item["ts"] // 10) for item in items)
    return buckets.most_common(1)[0][1] if buckets else 0


def summarize(records, app_lines):
    by_stage = defaultdict(list)
    for record in records:
        by_stage[record["stage"]].append(record)
    order = sorted(by_stage, key=lambda stage: min(item["ts"] for item in by_stage[stage]))
    spans = {stage: (min(i["ts"] for i in by_stage[stage]), max(i["ts"] for i in by_stage[stage]))
             for stage in order}

    out = ["# 단계별 요약 (서버 로그 기준)", "",
           "서버가 기록한 접속 요청을 attacker 쪽 요청 기록과 대조해 단계별로 묶은 것이다. 시각은 UTC.",
           "건수·응답 바이트는 access log 기준이고, User-Agent·X-Forwarded-For 는 감사 로그(AUDIT) 기준이다.", "",
           "| 단계 | 시각 | 요청 | 게이트웨이 | 회원 서비스 | 초당 요청 | 상태 코드 | 응답 바이트 합계 | 최대 응답 1건 |",
           "|---|---|---|---|---|---|---|---|---|"]
    for stage in order:
        items = by_stage[stage]
        access = [i for i in items if i["source"] in ACCESS_SOURCES]
        statuses = Counter(status_class(i["status"]) for i in access)
        start, end = spans[stage]
        seconds = max(end - start, 0.001)
        total = sum(to_int(i["bytes"]) for i in access)
        biggest = max((to_int(i["bytes"]) for i in access), default=0)
        out.append(f"| {STAGE_TITLES.get(stage, stage)} | {fmt(start)}–{fmt(end)} | {len(access)} | "
                   f"{sum(1 for i in access if i['service'] == 'gateway')} | "
                   f"{sum(1 for i in access if i['service'] == 'module-svc-member')} | "
                   f"{len(access) / seconds:.1f} | {dict(sorted(statuses.items()))} | {total:,} | {biggest:,} |")
    out.append("")

    for stage in order:
        items = by_stage[stage]
        access = [i for i in items if i["source"] in ACCESS_SOURCES]
        audits = [i for i in items if i["source"] == "audit"]
        start, end = spans[stage]
        out.append(f"## {STAGE_TITLES.get(stage, stage)}")
        out.append("")
        out.append(f"- 시각: {fmt(start, '%H:%M:%S.%f')[:-3]} – {fmt(end, '%H:%M:%S.%f')[:-3]} UTC "
                   f"({end - start:.1f}초), 요청 {len(access)}건")
        if access:
            clients = sorted(set(i["remote"] for i in access))
            out.append(f"- 서버가 본 클라이언트 IP: {clients}")
            xff = sorted(set(i["xff"] for i in audits if i["xff"] not in ("", "-")))
            if xff:
                out.append(f"- X-Forwarded-For: {xff}")
            out.append(f"- 10초 버킷 최다 요청: {peak_rate(access)}건")
        paths = Counter((i["service"], i["method"], i["path"]) for i in access)
        out.append(f"- 경로(서비스·메서드·경로 조합 {len(paths)}가지):")
        for (service, method, path), count in paths.most_common(50):
            statuses = sorted(set(i["status"] for i in access
                                  if i["method"] == method and i["path"] == path and i["service"] == service))
            out.append(f"  - `{method} {path}` ({service}) ×{count} → {','.join(statuses)}")
        uas = Counter(i["ua"] for i in audits if i["ua"])
        if uas:
            out.append("- User-Agent:")
            for ua, count in uas.most_common(8):
                out.append(f"  - `{ua}` ×{count}")
        out.append("")

    out.append("## 애플리케이션 로그에 남은 흔적 (접속 로그 제외)")
    out.append("")

    def stage_of(ts):
        # 요청 뒤에 늦게 찍히는 흔적(Eureka 클라이언트가 3초 뒤에 Unregistering, 종료 절차 등)까지
        # 그 단계 것으로 본다. probe 와 other 는 전 구간에 흩어져 있어 단계 판정에 쓰지 않는다.
        def within(start, end):
            return start - 0.5 <= ts <= end + 6.0

        best = None
        for stage, (start, end) in spans.items():
            if stage not in ("probe", "other", "operator-wait") and within(start, end):
                best = stage
        if best is None and "operator-wait" in spans:
            # 운영자 조치는 앞 공격 단계가 끝난 직후부터 본다. 재시작으로 새로 뜬 pod 의 기동 로그까지 포함된다.
            start, end = spans["operator-wait"]
            before = [spans[other][1] for other in spans
                      if spans[other][0] < start and other not in ("probe", "other")]
            if before and within(max(before), end):
                best = "operator-wait"
        return best

    hits = defaultdict(list)
    for line in app_lines:
        for title, pattern in APP_TRACE:
            if pattern.search(line["message"]):
                hits[title].append(line)
    if not hits:
        out.append("_(없음)_")
    for title, _ in APP_TRACE:
        lines = hits.get(title)
        if not lines:
            continue
        out.append(f"### {title} — {len(lines)}건")
        out.append("")
        for line in lines[:60]:
            stage = stage_of(line["ts"])
            where = STAGE_TITLES.get(stage, "단계 밖") if stage else "단계 밖"
            extra = f" (+스택 트레이스 {line['stack']}줄)" if line["stack"] else ""
            out.append(f"- {line['app_ts']} [{line['service']}] {line['level']} `{line['logger']}` : "
                       f"{line['message'][:200]}{extra}  ← {where}")
        out.append("")

    out.append("## 로그에 나타난 Eureka 주소")
    out.append("")
    urls = Counter()
    for line in app_lines:
        for match in EXTERNAL_URL.finditer(line["message"]):
            url = match.group(1) or match.group(2)
            urls[url.split("/apps")[0].rstrip("/")] += 1
    for url, count in urls.most_common(20):
        kind = "정상" if url == LEGIT_EUREKA.rstrip("/") else "**비정상(공격자)**"
        out.append(f"- `{url}` ×{count} — {kind}")
    if not urls:
        out.append("_(애플리케이션 로그에 Eureka 주소가 적힌 줄이 없다)_")
    out.append("")
    return "\n".join(out) + "\n"


def main(argv):
    tags = DEFAULT_TAGS
    for arg in argv[1:]:
        if arg.startswith("tags="):
            tags = arg.split("=", 1)[1]
    tag_list = [t for t in tags.split(",") if t]
    missing = [t for t in tag_list if not os.path.isdir(os.path.join(LOGS, t))]
    if missing:
        sys.exit(f"캡처 디렉터리가 없습니다: {', '.join(missing)} (evidence/logs/<tag>/)")

    records, app_lines = load(tag_list)
    paired, unpaired = enrich(records)
    attacker_rows = load_attacker_rows()
    nuclei_window = load_nuclei_window()
    for record in records:
        record["stage"] = label(record, attacker_rows, nuclei_window)

    write_csv(records)
    with open(OUT_MD, "w") as handle:
        handle.write(summarize(records, app_lines))
    stages = Counter(record["stage"] for record in records)
    print(f"tags={tag_list} records={len(records)} app_lines={len(app_lines)} "
          f"(access log ↔ AUDIT 짝 {paired}, 짝 없음 {unpaired})")
    for stage, count in sorted(stages.items()):
        print(f"  {stage:<30} {count:>5}")
    print(f"wrote {os.path.relpath(OUT_CSV, ROOT)}, {os.path.relpath(OUT_MD, ROOT)}")


if __name__ == "__main__":
    main(sys.argv)
