#!/usr/bin/env bash
# 랩을 배포한다: 네임스페이스·볼륨 → 공격 스크립트 ConfigMap → 파드 4개(eureka, gateway, member, attacker).
#
# 사전 조건: scripts/build.sh 와 scripts/stage_jars.sh 로 JAR 이 랩 PVC 에 있어야 한다.
# JAR 은 컨테이너가 뜰 때 읽으므로, JAR 을 바꿔 스테이징한 뒤에는 --restart 를 줘야
# 서비스 파드 3개가 새 JAR 으로 다시 뜬다.
#
# 사용: scripts/deploy.sh [--restart] [--no-wait]
set -euo pipefail
source "$(dirname "$0")/common.sh"

WAIT=1
RESTART=0
for arg in "$@"; do
  case "$arg" in
    --no-wait) WAIT=0 ;;
    --restart) RESTART=1 ;;
    *) echo "unknown option: $arg"; exit 2 ;;
  esac
done

kubectl --kubeconfig "$K" apply -f "$ROOT/k8s/namespace.yaml"
kubectl --kubeconfig "$K" apply -f "$ROOT/k8s/storage.yaml"

# 공격 스크립트와 Nuclei 템플릿을 ConfigMap 으로 올린다. 스크립트는 attacker 파드의 /attack 에 읽기 전용으로 마운트된다.
args=()
for f in "$ROOT"/attack/*.py "$ROOT"/attack/*.sh; do args+=(--from-file="$f"); done
kubectl --kubeconfig "$K" -n "$NS" create configmap attacker-scripts "${args[@]}" --dry-run=client -o yaml \
  | kubectl --kubeconfig "$K" apply -f -
kubectl --kubeconfig "$K" -n "$NS" create configmap attacker-nuclei-templates \
  --from-file="$ROOT/attack/nuclei-templates/" --dry-run=client -o yaml \
  | kubectl --kubeconfig "$K" apply -f -

kubectl --kubeconfig "$K" apply -f "$ROOT/k8s/lab.yaml"

if [ "$RESTART" = 1 ]; then
  k rollout restart deploy/eureka-server deploy/gateway deploy/module-svc-member
fi

# 적용 결과를 검증한다. 매니페스트의 문서 구분 실수 등으로 객체가 조용히 빠질 수 있다.
for svc in eureka-server gateway module-svc-member; do
  kubectl --kubeconfig "$K" -n "$NS" get service "$svc" >/dev/null 2>&1 \
    || { echo "service/$svc 가 생성되지 않았습니다. k8s/lab.yaml 을 확인하세요."; exit 1; }
done

if [ "$WAIT" = 1 ]; then
  for d in eureka-server gateway module-svc-member attacker; do
    k rollout status "deploy/$d" --timeout=420s
  done
  k get pods -o wide
fi
