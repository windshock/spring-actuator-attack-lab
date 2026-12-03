#!/bin/sh
# 실제 스캐너(Nuclei)를 있는 그대로 돌려, 탐색 단계의 서버 로그 시그니처를 남긴다.
# attacker 파드 안에서 실행한다.
#
# 템플릿은 대상 기술(Spring Boot / Actuator / Jolokia / Swagger)의 태그로 걸러낸 60종 전부다.
# RCE 등 상태를 바꾸는 익스플로잇 템플릿도 그대로 포함한다. 공격자가 "안전한 것"만 고르지 않기 때문이다.
# 그 결과 남는 라우트 같은 흔적은 두었다가 90_cleanup_routes.py 가 마지막에 치운다.
# 도구 설정(rate limit 150, 동시 요청 25)은 기본값 그대로다.
#
# 사용: sh 02_nuclei.sh
set -eu

VERSION="${NUCLEI_VERSION:-3.3.4}"
BIN=/tool/nuclei
GATEWAY="${LAB_GATEWAY:-http://gateway:8080}"
OUT="${EVIDENCE:-/evidence}/nuclei"
mkdir -p "$OUT"

# 바이너리가 없으면 GitHub Releases 에서 받는다. 정적 바이너리라 Alpine 에서 그대로 실행된다.
if [ ! -x "$BIN" ]; then
  echo "[nuclei] downloading nuclei ${VERSION} linux/amd64"
  wget -q -O /tool/nuclei.zip \
    "https://github.com/projectdiscovery/nuclei/releases/download/v${VERSION}/nuclei_${VERSION}_linux_amd64.zip"
  unzip -o -q /tool/nuclei.zip -d /tool
  rm -f /tool/nuclei.zip
  chmod +x /tool/nuclei
fi
"$BIN" -version 2>&1 | head -4

START=$(date -u +%Y-%m-%dT%H:%M:%SZ)
echo "$START" > "$OUT/start.txt"
echo "[nuclei] start $START  target=$GATEWAY  templates=$(ls /attack/nuclei-templates/*.yaml | wc -l)"

# -duc : 바이너리·템플릿 자동 업데이트 검사를 끈다. 받아 둔 버전과 템플릿을 그대로 쓴다.
# -system-resolvers : Nuclei 의 자체 DNS 확인자는 클러스터 내부 이름(gateway)을 풀지 못한다. 시스템 확인자를 쓴다.
# -srd : 매칭된 요청/응답을 저장해 증거로 쓴다.
# -silent 를 빼고 run.log 에 전체 출력을 남긴다. 로드된 템플릿 수, OAST 서버 상태, 실패 이유가 여기에 보인다.
"$BIN" -duc -nc -system-resolvers -t /attack/nuclei-templates -u "$GATEWAY" \
  -srd "$OUT/sr" -o "$OUT/findings.txt" > "$OUT/run.log" 2>&1 || echo "[nuclei] exit=$?"

END=$(date -u +%Y-%m-%dT%H:%M:%SZ)
echo "$END" > "$OUT/end.txt"
grep -E '^\[(INF|WRN|ERR)\]' "$OUT/run.log" | grep -vE 'metrics server|nuclei-ignore|cloud is disabled' | head -40
echo "[nuclei] end $END  findings: $(grep -c . "$OUT/findings.txt" 2>/dev/null || echo 0)"
echo "[nuclei] saved to $OUT"
