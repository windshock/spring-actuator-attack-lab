# 공격 뒤 게이트웨이가 Eureka 에 DOWN 으로 남은 사건 (2026-12-03 최종 실행)

최종 실행(09:40:33 ~ 09:46:48 UTC)이 끝난 뒤 게이트웨이가 Service 에서 빠져 있었다.
원인은 7단계(env POST + refresh 체인)에서 게이트웨이 자체에 들어간 `POST /actuator/refresh` 다.
`docs/log-patterns.md` 4.5 절의 근거 파일이다. 시각은 UTC.

## 경과

| 시각 | 관찰 | 근거 파일 |
|---|---|---|
| 09:44:09.116 | 공격자: 게이트웨이 `POST /actuator/refresh`(200, 3,240 ms) | `gateway-after-0944.log` |
| 09:44:12.353 | 게이트웨이 앱 로그: `Unregistering application GATEWAY with eureka with status DOWN`, `Ignoring onDemand update due to rate limiter` | `gateway-after-0944.log` 143~153번 줄 부근 |
| 09:44:12.365 | Eureka 서버: `Registered instance GATEWAY/… with status DOWN`. 이 뒤 UP 등록이 없다 | `eureka-server-after-0944.log` |
| 09:44 부터 | 게이트웨이 readiness probe(`GET /actuator/health`)가 503. 그 전까지는 200 | `probe-status-per-minute.txt` |
| 09:47:34 | pod `Ready=False`. 공격 스크립트가 끝난 뒤라 실행 중에는 드러나지 않았다 | `pod-conditions.txt` |
| 10:04 | 공격자 pod 에서 `http://gateway:8080` 접속이 `Connection refused` | `member-xff-spoof-test.log` (같은 실험 중 발견) |
| 10:08:25 | 레지스트리: `GATEWAY … status=DOWN lastUpdated=09:44:12Z`. health 본문 `eureka` 지표 DOWN | `post-run-registry.txt`, `post-run-gateway-health.json` |
| 10:10:42 | 운영자가 `rollout restart deploy/gateway`. 10:11:14 새 pod Ready, 레지스트리 `UP` | `operator-restart.txt` |

## health 본문 (10:08, pod IP 직접 호출, 503)

```json
{"description":"Remote status from Eureka server","status":"DOWN","components":{"discoveryComposite":{"description":"Remote status from Eureka server","status":"DOWN","components":{"discoveryClient":{"status":"UP","details":{"services":["module-svc-member"]}},"eureka":{"description":"Remote status from Eureka server","status":"DOWN","details":{"applications":{"MODULE-SVC-MEMBER":1}}}}},"diskSpace":{"status":"UP",…},"livenessState":{"status":"UP"},"ping":{"status":"UP"},"reactiveDiscoveryClients":{"status":"UP",…},"readinessState":{"status":"UP"},"refreshScope":{"status":"UP"}},"groups":["liveness","readiness"]}
```

전체 본문은 `post-run-gateway-health.json` 에 있다. `readinessState` 는 `UP` 인데 전체 상태가
`DOWN` 이라 probe 가 실패했다. probe 경로가 `/actuator/health`(전체)이기 때문이다.

## 함께 기록한 실험: X-Forwarded-For 조작

게이트웨이 복구 전에 발견한 사실을 확인한 실험이다. 공격자 pod 에서 `X-Forwarded-For: 203.0.113.x` 를
넣어 보냈다. 원문은 `member-xff-spoof-test.log`(회원 서비스)와 `gateway-after-0944.log` 끝부분(게이트웨이)에 있다.

```text
2026-12-03 10:06:50.220 INFO 1 --- [or-http-epoll-3] AUDIT : remote=203.0.113.5 xff="203.0.113.5" method=GET uri="/actuator/health" status=503 reqBytes=- respBytes=901 ua="xff-spoof-test/1.0" ms=2
2026-12-03 10:06:50.230 INFO 1 --- [nio-8080-exec-3] AUDIT : remote=203.0.113.9 xff="203.0.113.9" method=GET uri="/actuator/health" status=200 reqBytes=0 respBytes=553 ua="xff-spoof-test/1.0" ms=2
10.233.69.90 - - [03/Dec/2026:10:06:50 +0000] "GET /actuator/health HTTP/1.1" 200 565 "xff-spoof-test/1.0" "-" 4 xff=203.0.113.9,203.0.113.9
```

- 감사 로그(`AUDIT`)의 `remote=` 은 클라이언트가 보낸 XFF 값으로 바뀐다. 두 서비스 모두 그렇다.
- Tomcat access log 의 `%h`(`10.233.69.90`, 게이트웨이 pod IP)만 진짜 TCP 피어다.
- 게이트웨이가 자기가 본 클라이언트 주소를 XFF 에 덧붙여 값이 두 번 들어갔다.

## 파일

| 파일 | 내용 |
|---|---|
| `gateway-after-0944.log` | 게이트웨이 로그 원문(09:44 부터, kubelet probe 줄 제외). 09:44:12 재등록 과정과 09:45:55~의 500(운영자 재시작 대기) 포함 |
| `eureka-server-after-0944.log` | Eureka 서버 로그 원문(09:44 부터, evict task 줄 제외) |
| `probe-status-per-minute.txt` | 게이트웨이 readiness probe 응답을 분 단위로 집계(`분 상태 코드 건수`) |
| `pod-conditions.txt`, `post-run-registry.txt`, `post-run-gateway-health.json` | 10:08 의 pod 조건, 레지스트리, health 본문 |
| `member-xff-spoof-test.log` | 회원 서비스 로그(XFF 실험 구간) |
| `operator-restart.txt` | 운영자 재시작 기록 |

이 뒤로는 `scripts/run_attack.sh` 가 끝날 때 `scripts/reset_gateway.sh` 로 상태를 확인하고 필요하면
재시작한다. 그 기록은 `evidence/post-run-gateway/` 에 남는다(실행할 때마다 덮어쓴다).

같은 요청의 재현 실험(2026-12-04, 게이트웨이 3회 중 2회 재현)은 `evidence/refresh-experiment/` 에 있다.
