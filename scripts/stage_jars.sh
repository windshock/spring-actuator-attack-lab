#!/usr/bin/env bash
# 빌드 PVC(jvm-build-data)의 JAR 3개를 랩 PVC(spring-actuator-lab-data)로 복사한다.
#
# 두 PVC는 네임스페이스가 달라서 한 파드에 같이 마운트할 수 없다. kubectl exec 파이프로
# 스트리밍해 Mac 디스크에는 쓰지 않고, 양쪽 sha256 을 대조한다.
#
# 사용: scripts/stage_jars.sh <build-label>
set -euo pipefail
source "$(dirname "$0")/common.sh"

LABEL="${1:?usage: scripts/stage_jars.sh <build-label>}"
HELPER="jvm-build-helper-spring-actuator"
STAGING="spring-actuator-lab-jar-staging"

cleanup() {
  kubectl --kubeconfig "$K" -n "$BUILD_NS" delete pod "$HELPER" --ignore-not-found --wait=false >/dev/null 2>&1 || true
  kubectl --kubeconfig "$K" -n "$NS" delete pod "$STAGING" --ignore-not-found --wait=false >/dev/null 2>&1 || true
}
trap cleanup EXIT
cleanup   # 남아 있는 파드가 있으면 먼저 지운다
sleep 3

# 랩 네임스페이스와 JAR 볼륨(PV/PVC)이 없으면 만든다. deploy.sh 가 다시 적용해도 충돌하지 않는다.
kubectl --kubeconfig "$K" apply -f "$ROOT/k8s/namespace.yaml" >/dev/null
kubectl --kubeconfig "$K" apply -f "$ROOT/k8s/storage.yaml" >/dev/null
for i in $(seq 1 30); do
  phase=$(kubectl --kubeconfig "$K" -n "$NS" get pvc "$LAB_PVC" -o jsonpath='{.status.phase}' 2>/dev/null || echo)
  [ "$phase" = "Bound" ] && break
  sleep 2
done
[ "$phase" = "Bound" ] || { echo "lab PVC $LAB_PVC is not bound (phase=$phase)"; exit 1; }

kubectl --kubeconfig "$K" apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: $HELPER
  namespace: $BUILD_NS
  labels:
    app.kubernetes.io/part-of: jvm-build
spec:
  restartPolicy: Never
  nodeSelector:
    kubernetes.io/hostname: $NODE
  volumes:
    - name: data
      persistentVolumeClaim:
        claimName: $BUILD_PVC
        readOnly: true
  containers:
    - name: helper
      image: busybox:stable
      imagePullPolicy: IfNotPresent
      command: [sh, -c, "sleep 1800"]
      resources:
        requests: {cpu: 10m, memory: 16Mi}
        limits: {cpu: 500m, memory: 64Mi}
      volumeMounts:
        - name: data
          mountPath: /data
          readOnly: true
---
apiVersion: v1
kind: Pod
metadata:
  name: $STAGING
  namespace: $NS
  labels:
    spring-actuator-lab: "true"
spec:
  restartPolicy: Never
  nodeSelector:
    kubernetes.io/hostname: $NODE
  volumes:
    - name: jars
      persistentVolumeClaim:
        claimName: $LAB_PVC
  containers:
    - name: staging
      image: busybox:stable
      imagePullPolicy: IfNotPresent
      command: [sh, -c, "sleep 1800"]
      resources:
        requests: {cpu: 10m, memory: 16Mi}
        limits: {cpu: 500m, memory: 64Mi}
      volumeMounts:
        - name: jars
          mountPath: /jars
EOF

echo "waiting for helper pods..."
for i in $(seq 1 60); do
  h=$(kubectl --kubeconfig "$K" -n "$BUILD_NS" get pod "$HELPER" -o jsonpath='{.status.phase}' 2>/dev/null || echo)
  s=$(kubectl --kubeconfig "$K" -n "$NS" get pod "$STAGING" -o jsonpath='{.status.phase}' 2>/dev/null || echo)
  [ "$h" = "Running" ] && [ "$s" = "Running" ] && break
  sleep 2
done
[ "$h" = "Running" ] && [ "$s" = "Running" ] || { echo "helper pods did not start (helper=$h staging=$s)"; exit 1; }

for j in $JARS; do
  src_dir="/data/builds/$LABEL"
  if ! kubectl --kubeconfig "$K" -n "$BUILD_NS" exec "$HELPER" -c helper -- test -f "$src_dir/$j"; then
    echo "missing: $src_dir/$j"; exit 1
  fi
  echo "copy $j"
  kubectl --kubeconfig "$K" -n "$BUILD_NS" exec "$HELPER" -c helper -- cat "$src_dir/$j" 2>/dev/null \
    | kubectl --kubeconfig "$K" -n "$NS" exec -i "$STAGING" -c staging -- sh -c "cat > /jars/$j" 2>/dev/null
  src=$(kubectl --kubeconfig "$K" -n "$BUILD_NS" exec "$HELPER" -c helper -- sha256sum "$src_dir/$j" | awk '{print $1}')
  dst=$(kubectl --kubeconfig "$K" -n "$NS" exec "$STAGING" -c staging -- sha256sum "/jars/$j" | awk '{print $1}')
  if [ "$src" != "$dst" ]; then echo "checksum mismatch: $j ($src vs $dst)"; exit 1; fi
  echo "  ok  sha256=$src"
done

kubectl --kubeconfig "$K" -n "$NS" exec "$STAGING" -c staging -- sh -c 'ls -la /jars'
echo "staged build label: $LABEL" > "$ROOT/.staged-build"
echo "done: JARs staged into $NS/$LAB_PVC (build label $LABEL)"
