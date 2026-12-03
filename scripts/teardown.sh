#!/usr/bin/env bash
# 랩을 내린다.
#
# scripts/teardown.sh          파드·서비스·ConfigMap 만 삭제. 네임스페이스와 JAR 볼륨은 남는다(재배포가 빠르다).
# scripts/teardown.sh --yes    네임스페이스·PVC·PV 까지 삭제. hostPath(/data/spring-actuator-lab)의
#                              디렉터리는 노드에 남으므로 필요하면 노드에서 직접 지운다.
set -euo pipefail
source "$(dirname "$0")/common.sh"

kubectl --kubeconfig "$K" delete -f "$ROOT/k8s/lab.yaml" --ignore-not-found --wait=true
kubectl --kubeconfig "$K" -n "$NS" delete configmap attacker-scripts attacker-nuclei-templates --ignore-not-found
rm -f "$ROOT/.staged-build"

if [ "${1:-}" = "--yes" ]; then
  kubectl --kubeconfig "$K" delete pvc "$LAB_PVC" --ignore-not-found
  kubectl --kubeconfig "$K" delete pv spring-actuator-lab-pv --ignore-not-found
  kubectl --kubeconfig "$K" delete namespace "$NS" --ignore-not-found --wait=true
fi
echo "lab removed ($NS)"
