#!/usr/bin/env bash
# JAR 3개(eureka-server, gateway, member-service)를 DFIRtx dev 클러스터 빌더로 빌드한다.
# Mac 에서는 Gradle 이나 의존성 해석을 돌리지 않는다(로컬 디스크 절약 정책).
#
# 사용: scripts/build.sh <label> [jvmbuild.py 추가 옵션]
#   예) scripts/build.sh spring-actuator-20261203-1
# 기록: artifacts/builds/k8s/<label>/ (manifest.json, build.log, dependencies.txt, checksums.sha256)
# JAR : 클러스터 PVC jvm-build-data 의 /data/builds/<label>/ 에만 남는다.
set -euo pipefail
source "$(dirname "$0")/common.sh"

LABEL="${1:?usage: scripts/build.sh <label>  (소문자·숫자·하이픈, 예: spring-actuator-20261203-1)}"
shift

cd "$ROOT"
python3 "$JVMBUILD" build "$ROOT" --label "$LABEL" --jdk 11 --tasks bootJar "$@"
