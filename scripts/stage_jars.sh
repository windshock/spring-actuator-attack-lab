#!/usr/bin/env bash
# 빌드 PVC(jvm-build-data)의 JAR 3개를 랩 PVC(spring-actuator-lab-data)로 복사한다.
#
# 두 PVC는 네임스페이스가 달라서 한 파드에 같이 마운트할 수 없다. 또한 이 클러스터에서는
# kubectl exec -i 의 stdin 이 약 32KB 에서 잘려(2026-12-03 확인, kubectl v1.32.0 → k8s v1.36.5)
# kubectl cp 나 exec 파이프로 큰 파일을 옮길 수 없다. 그래서 클러스터 안에서 주고받는다.
#
#   1) jvm-build 에 임시 파드: 빌드 PVC 를 읽기 전용으로 마운트하고 /data/builds/<label> 만 pod IP 로 HTTP 제공
#   2) spring-actuator-lab 에 임시 파드: 랩 PVC 를 마운트하고 wget 으로 JAR 을 내려받는다
#   3) 양쪽 sha256 을 대조하고 두 파드를 지운다
#
# HTTP 제공은 파드 IP 로만 접근 가능하고 복사가 끝나면 바로 내려간다.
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

kb() { kubectl --kubeconfig "$K" -n "$BUILD_NS" "$@"; }
kl() { kubectl --kubeconfig "$K" -n "$NS" "$@"; }

kb apply -f - >/dev/null <<EOF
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
      command: [sh, -c, "httpd -f -p 8080 -h /data/builds/$LABEL"]
      resources:
        requests: {cpu: 10m, memory: 16Mi}
        limits: {cpu: 500m, memory: 64Mi}
      volumeMounts:
        - name: data
          mountPath: /data
          readOnly: true
EOF
kl apply -f - >/dev/null <<EOF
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
HELPER_IP=$(kubectl --kubeconfig "$K" -n "$BUILD_NS" get pod "$HELPER" -o jsonpath='{.status.podIP}')
echo "build dir served at http://$HELPER_IP:8080/ (cluster-internal, temporary)"

for j in $JARS; do
  src="/data/builds/$LABEL/$j"
  kb exec "$HELPER" -- test -f "$src" || { echo "missing: $src"; exit 1; }
  ok=0
  for attempt in 1 2 3 4 5; do   # httpd 가 올라오기 직전이면 한두 번 실패할 수 있다
    if kl exec "$STAGING" -- wget -q -O "/jars/$j" "http://$HELPER_IP:8080/$j" 2>/dev/null; then ok=1; break; fi
    sleep 2
  done
  [ "$ok" = 1 ] || { echo "download failed: $j"; exit 1; }
  src_sum=$(kb exec "$HELPER" -- sha256sum "$src" | awk '{print $1}')
  dst_sum=$(kl exec "$STAGING" -- sha256sum "/jars/$j" | awk '{print $1}')
  if [ "$src_sum" != "$dst_sum" ]; then echo "checksum mismatch: $j ($src_sum vs $dst_sum)"; exit 1; fi
  echo "ok  $j  sha256=$src_sum"
done

kl exec "$STAGING" -- sh -c 'ls -la /jars'
echo "staged build label: $LABEL" > "$ROOT/.staged-build"
echo "done: JARs staged into $NS/$LAB_PVC (build label $LABEL)"
