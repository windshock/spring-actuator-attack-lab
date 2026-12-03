# Spring Boot Actuator 노출 공격 랩 — 로그 패턴 가이드

Spring Boot Actuator 가 외부에 노출된 게이트웨이를 문서의 1~5단계(탐색 → 정보수집 → 탈취 → 권한 상승·RCE →
내부 서비스 호출)로 공격하고, **그때 서버 로그에 남는 패턴**을 개발자에게 보여주기 위한 랩이다.
DFIRtx dev 클러스터의 `spring-actuator-lab` 네임스페이스에서만 동작하고, 데이터는 전부 합성값이다.

> **실험 결과와 로그 패턴은 [`docs/log-patterns.md`](docs/log-patterns.md) 에 있다.** (랩 실행 후 작성)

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

### 무엇이 CVE이고 무엇이 설정 오류인가

원문 공격 흐름에서 CVE 는 RCE 단계의 **CVE-2022-22947**(Spring Cloud Gateway actuator SpEL 인젝션, Gateway 3.1.0 이하·3.0.6 이하)
하나다. heapdump·env 노출, API 문서 노출, 서비스 ID 자동 라우트, jolokia/shutdown 노출은 CVE 가 없는 **설정 오류**(CWE-215/200/16)다.
`/actuator/env` POST + `/actuator/refresh` 체인도 Spring 자체 CVE 는 아니고, 노출된 env POST 와 오래된 의존성의 조합이다.

## 디렉터리

```
eureka-server/ gateway/ member-service/   Gradle 멀티모듈 (JDK 11)
k8s/                                      namespace, storage(hostPath PV), lab.yaml
scripts/                                  build → stage_jars → deploy → attack → capture_logs → pull_evidence → teardown
attack/                                   attacker 파드 안에서 돌아가는 공격 스크립트와 Nuclei 템플릿
collect/                                  캡처한 로그에서 요청 타임라인을 뽑는 도구
docs/log-patterns.md                      개발자용 로그 패턴 가이드
evidence/                                 공격 증거와 서버 로그(랩 실행 결과)
artifacts/builds/k8s/<label>/             클러스터 빌드 기록(manifest, build.log, 의존성 트리, sha256)
```

## 실행 방법

Mac 에서는 Gradle 을 돌리지 않는다. 빌드는 클러스터 빌더(`~/Downloads/k8s-build/jvmbuild.py`)가 한다.

```sh
cd /Users/1004276/Downloads/spring-actuator
scripts/build.sh spring-actuator-$(date +%Y%m%d)-1     # 1) JAR 3개 빌드 (PVC jvm-build-data)
scripts/stage_jars.sh spring-actuator-$(date +%Y%m%d)-1 # 2) JAR 을 랩 PVC 로 복사 (sha256 대조)
scripts/deploy.sh                                      # 3) 네임스페이스·볼륨·ConfigMap·파드 4개 배포
scripts/attack.sh sh run_all.sh                        # 4) 1~5단계 공격 실행
scripts/capture_logs.sh final                          # 5) 서버 로그 → evidence/logs/final/
scripts/pull_evidence.sh                               # 6) attacker 파드의 /evidence → evidence/attacker/
python3 collect/timeline.py                            # 7) 요청 타임라인 → evidence/timeline.csv
scripts/teardown.sh                                    # 파드만 내리기 (JAR 볼륨은 유지)
scripts/teardown.sh --yes                              # 네임스페이스·PVC·PV 까지 삭제
```

단계별로 실행하려면 `scripts/attack.sh 01_scan.py`, `scripts/attack.sh sh 02_nuclei.sh` 처럼 하나씩 돌린다.

### 공격 스크립트 순서

| 순서 | 스크립트 | 원문 단계 |
|---|---|---|
| 01 | `01_scan.py` | 1) 탐색: 노출 경로 대량 요청 |
| 02 | `02_nuclei.sh` | 1) 탐색: 실제 스캐너(Nuclei, Spring 관련 태그 60종 전부) |
| 03 | `03_recon.py` | 2) 정보수집: info, env, gateway/routes, api-docs |
| 04 | `04_heapdump.py` | 3) 탈취: heapdump 내려받고 평문 비밀값·토큰·개인정보 추출 |
| 05 | `05_rce_gateway.py` | 4) CVE-2022-22947 RCE, 라우트 추가로 내부 서비스 노출 |
| 06 | `06_internal_service.py` | 5) 서비스 ID 경로로 내부 API·actuator 호출 |
| 07 | `07_rce_env_chain.py` | 4) env POST + refresh 체인(공격자 서버 콜백까지) |
| 08 | `08_jolokia_loggers_shutdown.py --shutdown` | 4) jolokia 읽기, loggers 변경, shutdown |
| 90 | `90_cleanup_routes.py` | 남은 라우트 정리 |

07 은 회원 서비스의 Eureka 등록을 잠시 끊으므로 06 뒤에 둔다.

## 알림

- **랩 전용이다.** 공격 스크립트는 기본적으로 `http://gateway:8080` 하나만 대상으로 삼고, 다른 호스트는 거부한다(`LAB_ALLOW_HOSTS`).
- **합성 데이터만 쓴다.** 비밀값은 전부 `LAB-ONLY-…`, `LABONLY…` 꼴의 가짜 값이다. 회원 이름·전화번호·이메일도 가짜다.
- **외부 노출이 없다.** 서비스는 ClusterIP 만 쓴다. 취약한 파드에는 빌드 PVC 를 마운트하지 않는다.
- 라우트 삭제·Eureka 주소 복구·로그 레벨 복원 단계는 **랩을 계속 쓰기 위한 운용 조치**다. 실제 공격자는 되돌리지 않는다.
- 이 클러스터에는 StorageClass 가 없어 JAR 볼륨은 dev06 의 hostPath(`/data/spring-actuator-lab`)다.
