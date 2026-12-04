# 재현 실험: `/actuator/refresh` 한 건과 Eureka 등록 상태 (2026-12-04)

2026-12-03 최종 실행에서 게이트웨이 자체의 refresh 뒤 Eureka 등록이 `DOWN` 으로 남아 readiness 가
실패했다(`evidence/post-run-gateway-down/`). 같은 요청 하나가 매번 그렇게 만드는지, 회원 서비스도
그런지 확인한 실험이다. `docs/log-patterns.md` 4.5 절의 근거다. 시각은 UTC.

실행: `scripts/experiment_refresh.sh <대상> 90`. `POST /actuator/refresh`(본문 없음,
`Content-Type: application/json`) 한 건을 보내고 90초간 레지스트리·health·pod 상태를 5초 간격으로
관찰한다. 12-04 08:53 실행부터는 응답 뒤 8초 동안 pod IP 로 `/actuator/health` 를 20ms 간격으로도
찍었다(`attack/refresh_probe.py`).

## 결과

| 디렉터리 | 대상 | 요청 | 결과 |
|---|---|---|---|
| `gateway-20261204T084303Z-415-no-content-type` | 게이트웨이 | `Content-Type` 없음 → **415** | refresh 가 일어나지 않음. 90초간 `UP` |
| `gateway-20261204T084503Z` | 게이트웨이 | 200 `[]` 3,248 ms | **`DOWN`**. 08:45:35 레지스트리 `DOWN`, 08:45:40 부터 health 503. `scripts/reset_gateway.sh` 로 복구(08:48:19~08:48:51) |
| `module-svc-member-20261204T084858Z` | 회원 서비스 | 200 `[]` 3,229 ms | `UP` 유지 |
| `gateway-20261204T085353Z` | 게이트웨이 | 200 `[]` | `UP` 유지. health 398회 호출 중 UP 아닌 구성요소 없음 |

12-03 실행까지 합치면 게이트웨이는 3회 중 2회 `DOWN` 이다. 경쟁 상태라 매번 생기지는 않는다.

## `DOWN` 이 된 실행과 안 된 실행의 로그 차이

둘 다 refresh 스레드에서 `EurekaServiceRegistry` 의 `Unregistering … DOWN`, `Registering … UP` 이
찍힌다. 차이는 그 직후이다.

`DOWN` (`gateway-20261204T084503Z/app-log-after-trigger.log`):

```text
2026-12-04 08:45:07.986 INFO 1 --- [oundedElastic-9] o.s.c.n.e.s.EurekaServiceRegistry : Registering application GATEWAY with eureka with status UP
2026-12-04 08:45:07.986 INFO 1 --- [oundedElastic-9] com.netflix.discovery.DiscoveryClient : Saw local status change event StatusChangeEvent [timestamp=1796373907986, current=UP, previous=DOWN]
2026-12-04 08:45:07.986 INFO 1 --- [nfoReplicator-0] com.netflix.discovery.DiscoveryClient : Saw local status change event StatusChangeEvent [timestamp=1796373907986, current=DOWN, previous=UP]
2026-12-04 08:45:07.986 WARN 1 --- [nfoReplicator-0] c.n.discovery.InstanceInfoReplicator : Ignoring onDemand update due to rate limiter
2026-12-04 08:45:07.986 INFO 1 --- [nfoReplicator-0] com.netflix.discovery.DiscoveryClient : DiscoveryClient_GATEWAY/gateway-85c7dccc64-xg5bk:gateway:8080: registering service...
```

`UP` 유지 (`gateway-20261204T085353Z/app-log-after-trigger.log`):

```text
2026-12-04 08:53:58.354 INFO 1 --- [oundedElastic-9] o.s.c.n.e.s.EurekaServiceRegistry : Registering application GATEWAY with eureka with status UP
2026-12-04 08:53:58.354 INFO 1 --- [oundedElastic-9] com.netflix.discovery.DiscoveryClient : Saw local status change event StatusChangeEvent [timestamp=1796374438354, current=UP, previous=DOWN]
2026-12-04 08:53:58.354 INFO 1 --- [nfoReplicator-0] com.netflix.discovery.DiscoveryClient : DiscoveryClient_GATEWAY/gateway-6864dc477d-csl5q:gateway:8080: registering service...
```

`DOWN` 이 된 실행에서는 복제 스레드(`nfoReplicator-0`)가 `UP` 등록 직후 상태를 다시 `DOWN` 으로
바꿨다. `UP` 유지 실행에는 그 줄이 없다. 그 순간 어느 health 지표가 `DOWN` 이었는지는 20ms 간격
관찰로도 잡지 못했다(`UP` 유지 실행에서만 빠른 관찰을 했다).

## 확인한 원인 구조 (배포한 JAR 의 바이트코드)

- `EurekaAutoServiceRegistration.start()`: `EurekaServiceRegistry.register()` → 이벤트 발행 → `running=true`.
  `stop()`: `deregister()` → `running=false`.
- `EurekaHealthCheckHandler`: Eureka 에 등록하는 인스턴스 상태를 애플리케이션 health 집계에서 만든다.
  `EurekaHealthIndicator` 는 집계에서 뺀다.
- `EurekaHealthIndicator`(health 의 `eureka` 지표): `eurekaClient.getInstanceRemoteStatus()`, 즉 서버에
  등록된 자기 상태를 그대로 보고한다("Remote status from Eureka server").

따라서 첫 재등록이 `DOWN` 으로 나가면 그 뒤로는 health 의 `eureka` 지표가 `DOWN` 을 유지하고,
인스턴스 상태도 `DOWN` 으로 다시 등록된다. 스스로 빠져나오지 못해 재시작이 필요하다. health 가
503 이 되는 시점은 등록보다 약 30초 뒤다(클라이언트의 레지스트리 조회 주기).

## 파일

각 디렉터리에 `observation.txt`(요청과 관찰 기록), `app-log-after-trigger.log`(요청 뒤 애플리케이션
로그, 접속 로그 제외)가 있다.
