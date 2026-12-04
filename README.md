# Spring Boot Actuator 노출 공격 랩 — 로그 패턴 가이드

Spring Boot Actuator 가 외부에 노출된 게이트웨이를 문서의 1~5단계(탐색 → 정보수집 → 탈취 → 권한 상승·RCE →
내부 서비스 호출)로 공격하고, **그때 서버 로그에 남는 패턴**을 개발자에게 보여주기 위한 랩이다.
DFIRtx dev 클러스터의 `spring-actuator-lab` 네임스페이스에서만 동작하고, 데이터는 전부 합성값이다.

> **실험 결과와 로그 패턴은 [`docs/log-patterns.md`](docs/log-patterns.md) 에 있다.**
> 2026-12-03 최종 실행(09:40:33 ~ 09:46:48 UTC)의 서버 로그를 기준으로 작성했다. 원문은 `evidence/` 다.

## 구성

```
attacker ──▶ gateway:8080 ──(서비스 ID 자동 라우트 /module-svc-member/**)──▶ module-svc-member:8080
                      │                                                      │
                      └──────────── eureka-server:8761 (서비스 등록/조회) ──────┘
```

| 구성요소 | 버전 | 넣은 취약 설정 |
|---|---|---|
| `gateway` | Spring Boot 2.6.15, Spring Cloud Gateway 3.1.0 | actuator `include: '*'`, discovery locator, `show-details: always` |
| `module-svc-member` | Spring Boot 2.6.15 | actuator `include: '*'`, env POST, shutdown, swagger(springfox 3.0.0), jolokia 1.6.2 |
| `eureka-server` | Spring Cloud Netflix 3.1.0 | 없음(기준선: health/info만 노출) |
| `attacker` | python:3.12-alpine + Nuclei 3.3.4 | 클러스터 안의 별도 파드라 공격자 IP가 로그에 실제로 남는다 |

두 서비스는 요청마다 접속 로그 한 줄과 감사 로그(`AUDIT`) 한 줄을 남긴다. 게이트웨이는 Reactor Netty
access log, 회원 서비스는 Tomcat access log 다. 형식은 `docs/log-patterns.md` 3장에 있다.

### 무엇이 CVE이고 무엇이 설정 오류인가

원문 공격 흐름에서 CVE 는 RCE 단계의 **CVE-2022-22947**(Spring Cloud Gateway actuator SpEL 인젝션, Gateway 3.1.0 이하·3.0.6 이하)
하나다. heapdump·env 노출, API 문서 노출, 서비스 ID 자동 라우트, jolokia/shutdown 노출은 CVE 가 없는 **설정 오류**(CWE-215/200/16)다.
`/actuator/env` POST + `/actuator/refresh` 체인도 Spring 자체 CVE 는 아니고, 노출된 env POST 와 오래된 의존성의 조합이다.

## 디렉터리

```
eureka-server/ gateway/ member-service/   Gradle 멀티모듈 (JDK 11)
k8s/                                      namespace, storage(hostPath PV), lab.yaml
scripts/                                  build → stage_jars → deploy → run_attack → teardown
attack/                                   attacker 파드 안에서 돌아가는 공격 스크립트와 Nuclei 템플릿
collect/timeline.py                       캡처한 로그에서 요청 타임라인과 단계별 요약을 뽑는 도구
docs/log-patterns.md                      개발자용 로그 패턴 가이드
evidence/                                 공격 증거와 서버 로그(랩 실행 결과)
artifacts/builds/k8s/<label>/             클러스터 빌드 기록(manifest, build.log, sha256)
```

## 실행 방법

Mac 에서는 Gradle 을 돌리지 않는다. 빌드는 클러스터 빌더(`~/Downloads/k8s-build/jvmbuild.py`)가 한다.

```sh
cd /Users/1004276/Downloads/spring-actuator
L=spring-actuator-$(date +%Y%m%d)-1
scripts/build.sh "$L"            # 1) JAR 3개 빌드 (PVC jvm-build-data)
scripts/stage_jars.sh "$L"       # 2) JAR 을 랩 PVC 로 복사 (sha256 대조)
scripts/deploy.sh --restart      # 3) 네임스페이스·볼륨·ConfigMap·파드 4개 배포. JAR 을 바꿨으면 --restart
scripts/run_attack.sh            # 4) 1~5단계 공격 실행. 단계마다 서버 로그 스냅샷, 끝나면 증거 수집·복구
python3 collect/timeline.py      # 5) 요청 타임라인 → evidence/timeline.csv, evidence/stage_summary.md
scripts/teardown.sh              # 파드만 내리기 (JAR 볼륨은 유지)
scripts/teardown.sh --yes        # 네임스페이스·PVC·PV 까지 삭제
```

`run_attack.sh 08` 처럼 시작 단계를 주면 그 단계부터 돈다. 단계 하나만 돌리려면
`scripts/attack.sh 01_scan.py`, `scripts/attack.sh sh 02_nuclei.sh` 처럼 한다.
JAR 은 PVC 에만 두고 Mac 으로 내려받지 않는다.

### 공격 스크립트 순서

| 순서 | 스크립트 | 원문 단계 |
|---|---|---|
| 01 | `01_scan.py` | 1) 탐색: 노출 경로 41개 대량 요청(스크립트 UA 3회 + 브라우저 UA 1회) |
| 02 | `02_nuclei.sh` | 1) 탐색: 실제 스캐너(Nuclei, Spring 관련 템플릿 60종 전부) |
| 03 | `03_recon.py` | 2) 정보수집: info, env, gateway/routes, api-docs |
| 04 | `04_heapdump.py` | 3) 탈취: heapdump 내려받고 평문 비밀값·토큰·개인정보 추출 |
| 05 | `05_rce_gateway.py` | 4) CVE-2022-22947 RCE, 라우트 추가로 내부 서비스 노출 |
| 06 | `06_internal_service.py` | 5) 서비스 ID 경로로 내부 API·actuator 호출 |
| — | `reset_member.sh` | **운영자 조치**: 07 뒤 회원 서비스 재시작 |
| 07 | `07_rce_env_chain.py` | 4) env POST + refresh 체인(공격자 서버 콜백까지) |
| 08 | `08_jolokia_loggers_shutdown.py --shutdown` | 4) jolokia 읽기, loggers 변경, shutdown |
| 90 | `90_cleanup_routes.py` | 남은 라우트 정리(랩 운영 조치) |
| — | `reset_gateway.sh` | **운영자 조치**: 게이트웨이 상태 확인, Eureka DOWN 등록이면 재시작 |

`run_attack.sh` 가 위 순서대로 다 돌린다. 07 은 회원 서비스의 Eureka 주소를 바꾸므로 06 뒤에 둔다.

## 실행 결과 (2026-12-03 최종 실행)

서버 접속 로그 기준. 자세한 수치와 원문 로그는 `evidence/stage_summary.md`, `docs/log-patterns.md`.

| 단계 | 요청 | 걸린 시간 | 서버 로그에 남은 것 |
|---|---|---|---|
| 1 탐색(스크립트 + 브라우저 UA) | 184 | 24초 | 404 위주, `GET /actuator/heapdump` 200 (51.5~55.3 MB) 4회 |
| 1 탐색(Nuclei) | 310 | 7초 | 221가지 경로, 404 95%, UA 261가지. 매칭 15종 |
| 2 정보수집 | 38 | 2초 | env·beans·routes·api-docs 200 |
| 3 heapdump | 5 | 3초 | 게이트웨이 53.2 MB, 회원 서비스 50.5 MB. 애플리케이션 로그엔 없음 |
| 4 CVE-2022-22947 | 13 | 0.5초 | `POST /actuator/gateway/routes/…` 201, `refresh` 200. `uid=0(root)`. 애플리케이션 로그엔 없음 |
| 5 내부 서비스 호출 | 19 | 0.2초 | `/module-svc-member/api/admin/members` 200 |
| 4 env + refresh 체인 | 9 | 72초 | 게이트웨이 env 405·refresh 200, 회원 서비스 env·refresh 200, 콜백 11건 |
| 4 jolokia·loggers·shutdown | 20 | 1초 | jolokia read 200, `loggers/ROOT` 204 ×3, `shutdown` 200 |

개발자에게 알릴 핵심은 다섯 가지다(`docs/log-patterns.md` 0장).

1. 전 단계가 접속 로그에 남는다. heapdump 탈취와 CVE-2022-22947 는 애플리케이션 로그에 남지 않는다.
2. 응답 바이트가 핵심이다. `GET /actuator/heapdump` 200 + 50 MB.
3. User-Agent 와 클라이언트 IP 는 근거가 못 된다. Nuclei 는 요청마다 UA 를 바꾸고, 감사 로그의
   `remote=` 은 클라이언트가 보낸 `X-Forwarded-For` 로 바뀐다.
4. `POST /actuator/loggers/ROOT` 로 애플리케이션 로그를 끌 수 있고, 그 요청 자체가 로그에서 빠진다.
5. 공격 뒤 게이트웨이가 Eureka 에 `DOWN` 으로 남아 health 503, readiness 실패가 되었다.
   (`evidence/post-run-gateway-down/`)

## 이 환경에서 확인한 것 (재현할 때 필요)

- **`kubectl exec -i` 로 표준입력을 보내면 약 32 KB 에서 끊긴다.** JAR 스테이징은 클러스터 안에서
  HTTP 로 당기도록 했다(`scripts/stage_jars.sh`).
- **Nuclei 는 `-system-resolvers` 가 필요하다.** 자체 리졸버로는 `gateway` 같은 클러스터 내부 이름을
  못 찾아 요청을 하나도 보내지 않는다. `oast.pro` 해석도 안 돼서 OAST 템플릿은 건너뛴다.
- **Reactor Netty 1.0.32 의 access log 속성명은 `reactor.netty.http.server.accessLogEnabled` 다.**
  옛 이름(`…accesslog`)은 무시된다. 기본 access log 에는 User-Agent 가 없다.
- **Spring Boot 2.6 은 `management.info.env.enabled` 가 기본 false 다.** `/actuator/info` 에
  `info.*` 값을 보여 주려면 켜야 한다.
- **`POST /actuator/env` 는 기본으로 405 다.** `management.endpoint.env.post.enabled=true` 인
  서비스만 200 이다(랩에서는 회원 서비스만 켰다). Nuclei 와 공격자의 시도는 405 로 남는다.
- **게이트웨이 자체에 `/actuator/refresh` 가 들어가면 Eureka 등록이 `DOWN` 으로 남을 수 있다.**
  재현 실험 3회 중 2회다(`scripts/experiment_refresh.sh`, 회원 서비스는 1회 실험에서 `UP` 유지).
  그러면 health 503, readiness 실패다. `scripts/reset_gateway.sh` 이 상태를 확인하고 재시작으로 복구한다.
- **Tomcat access log 는 몰아서 기록되고 시각은 초 단위다.** 회원 서비스 heapdump 줄은 5초 뒤에
  기록됐다. `kubectl logs --timestamps` 의 시각은 수집 시각(로컬 시간대)이다.
- **Kubernetes 에서 Spring Boot 는 전달 헤더 처리를 기본으로 켠다.** `server.forward-headers-strategy`
  가 없으면 `CloudPlatform` 감지(`KUBERNETES_SERVICE_HOST`)에 따라 켜고, `getRemoteAddress()` 와
  `getRemoteAddr()` 가 `X-Forwarded-For` 값을 돌려준다. TCP 피어 주소는 access log 에만 남는다.

## 알림

- **랩 전용이다.** 공격 스크립트는 기본적으로 `http://gateway:8080` 하나만 대상으로 삼고, 다른 호스트는 거부한다(`LAB_ALLOW_HOSTS`).
- **합성 데이터만 쓴다.** 비밀값은 전부 `LAB-ONLY-…`, `LABONLY…` 꼴의 가짜 값이다. 회원 이름·전화번호·이메일도 가짜다.
- **외부 노출이 없다.** 서비스는 ClusterIP 만 쓴다. 취약한 파드에는 빌드 PVC 를 마운트하지 않는다.
- 라우트 삭제·Eureka 주소 복구·로그 레벨 복원, 회원 서비스·게이트웨이 재시작은 **랩을 계속 쓰기 위한 운영 조치**다.
  실제 공격자는 되돌리지 않는다. `docs/log-patterns.md` 4.8 절에 운영 조치가 남긴 흔적을 따로 모았다.
- 이 클러스터에는 StorageClass 가 없어 JAR 볼륨은 dev06 의 hostPath(`/data/spring-actuator-lab`)다.
