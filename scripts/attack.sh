#!/usr/bin/env bash
# attacker 파드 안에서 공격 스크립트를 실행한다.
#
# 사용: scripts/attack.sh <python 스크립트> [인자...]      예) scripts/attack.sh 01_scan.py
#       scripts/attack.sh sh <shell 스크립트> [인자...]    예) scripts/attack.sh sh 08_nuclei.sh
set -euo pipefail
source "$(dirname "$0")/common.sh"

SCRIPT="${1:?usage: scripts/attack.sh <script.py|sh script.sh> [args...]}"
shift
if [ "$SCRIPT" = "sh" ]; then
  SCRIPT="${1:?usage: scripts/attack.sh sh <script.sh> [args...]}"
  shift
  RUN=(sh)
else
  RUN=(python3)
fi

k exec deploy/attacker -- "${RUN[@]}" "/attack/$SCRIPT" "$@"
