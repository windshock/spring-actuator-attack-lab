#!/usr/bin/env bash
# scripts/ 아래 스크립트가 공통으로 source 하는 설정.

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
K="${KUBECONFIG:-/Users/1004276/.kube/dfirtx-dev.yaml}"
NS="${LAB_NAMESPACE:-spring-actuator-lab}"
NODE="${LAB_NODE:-dfirtx-worker-dev06}"
# 범용 JVM 빌더 (~/Downloads/k8s-build/README.md)
JVMBUILD="${JVMBUILD:-/Users/1004276/Downloads/k8s-build/jvmbuild.py}"
BUILD_NS="jvm-build"
BUILD_PVC="jvm-build-data"
LAB_PVC="spring-actuator-lab-data"
JARS="eureka-server.jar gateway.jar member-service.jar"

# 랩 네임스페이스 대상 kubectl
k() {
  kubectl --kubeconfig "$K" -n "$NS" "$@"
}
