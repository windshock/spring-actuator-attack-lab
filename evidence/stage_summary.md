# 단계별 요약 (서버 로그 기준)

서버가 기록한 접속 요청을 attacker 쪽 요청 기록과 대조해 단계별로 묶은 것이다. 시각은 UTC.
건수·응답 바이트는 access log 기준이고, User-Agent·X-Forwarded-For 는 감사 로그(AUDIT) 기준이다.

| 단계 | 시각 | 요청 | 게이트웨이 | 회원 서비스 | 초당 요청 | 상태 코드 | 응답 바이트 합계 | 최대 응답 1건 |
|---|---|---|---|---|---|---|---|---|
| kubelet readiness probe (공격과 무관) | 09:39:34–09:46:44 | 71 | 40 | 31 | 0.2 | {'2xx': 58, '5xx': 13} | 51,970 | 901 |
| 1단계 탐색 — 경로 대량 요청 (스크립트) | 09:40:33–09:40:51 | 142 | 131 | 11 | 7.8 | {'2xx': 58, '4xx': 84} | 162,914,046 | 55,274,600 |
| 1단계 탐색 — 같은 경로를 브라우저 UA 로 재요청 | 09:40:52–09:40:58 | 48 | 44 | 4 | 7.9 | {'2xx': 20, '4xx': 28} | 53,850,278 | 53,436,031 |
| 1단계 탐색 — 실제 스캐너 Nuclei | 09:41:03–09:41:10 | 310 | 310 | 0 | 43.6 | {'2xx': 15, '4xx': 295} | 606,151 | 166,819 |
| 2단계 정보 수집 | 09:44:00–09:44:04 | 40 | 28 | 12 | 9.4 | {'2xx': 37, '4xx': 3} | 760,762 | 166,819 |
| 3단계 탈취 — heapdump | 09:44:02–09:44:05 | 5 | 3 | 2 | 1.8 | {'2xx': 5} | 154,208,223 | 53,160,427 |
| 4단계 RCE — CVE-2022-22947 | 09:44:06–09:44:07 | 13 | 13 | 0 | 28.5 | {'2xx': 13} | 8,345 | 5,283 |
| 5단계 내부 서비스 호출 | 09:44:08–09:44:08 | 19 | 12 | 7 | 116.8 | {'2xx': 14, '4xx': 5} | 136,794 | 66,284 |
| 4단계 RCE 체인 — env POST + refresh | 09:44:09–09:45:21 | 9 | 6 | 3 | 0.1 | {'2xx': 8, '4xx': 1} | 447 | 137 |
| 운영자 대기 (재시작 뒤 경로 정상화 확인) | 09:45:54–09:46:48 | 13 | 8 | 5 | 0.2 | {'2xx': 7, '5xx': 6} | 4,987 | 610 |
| 4단계 — jolokia·loggers | 09:46:31–09:46:31 | 18 | 9 | 9 | 20.0 | {'2xx': 18} | 138,571 | 65,366 |
| 4단계 — shutdown | 09:46:31–09:46:31 | 2 | 1 | 1 | 2.1 | {'2xx': 2} | 70 | 35 |
| 정리 — 남은 라우트 삭제 | 09:46:48–09:46:48 | 2 | 2 | 0 | 502.8 | {'2xx': 2} | 630 | 315 |

## kubelet readiness probe (공격과 무관)

- 시각: 09:39:34.000 – 09:46:44.031 UTC (430.0초), 요청 71건
- 서버가 본 클라이언트 IP: ['10.233.69.1']
- 10초 버킷 최다 요청: 2건
- 경로(서비스·메서드·경로 조합 2가지):
  - `GET /actuator/health` (gateway) ×40 → 200,503
  - `GET /actuator/health` (module-svc-member) ×31 → 200
- User-Agent:
  - `kube-probe/1.36` ×71

## 1단계 탐색 — 경로 대량 요청 (스크립트)

- 시각: 09:40:33.852 – 09:40:51.943 UTC (18.1초), 요청 142건
- 서버가 본 클라이언트 IP: ['10.233.69.1', '10.233.69.79', '10.233.69.90']
- X-Forwarded-For: ['10.233.69.79']
- 10초 버킷 최다 요청: 80건
- 경로(서비스·메서드·경로 조합 46가지):
  - `GET /actuator/` (gateway) ×6 → 200
  - `GET /actuator/health` (gateway) ×5 → 200
  - `GET /actuator` (gateway) ×3 → 200
  - `GET /actuator/` (module-svc-member) ×3 → 200
  - `GET /actuator/info` (gateway) ×3 → 200
  - `GET /v2/api-docs` (gateway) ×3 → 404
  - `GET /v3/api-docs` (gateway) ×3 → 404
  - `GET /swagger-ui.html` (gateway) ×3 → 404
  - `GET /module-svc-member/actuator/` (gateway) ×3 → 200
  - `GET /actuator` (module-svc-member) ×3 → 200
  - `GET /module-svc-member/actuator` (gateway) ×3 → 200
  - `GET /env` (gateway) ×3 → 404
  - `GET /health` (gateway) ×3 → 404
  - `GET /info` (gateway) ×3 → 404
  - `GET /metrics` (gateway) ×3 → 404
  - `GET /trace` (gateway) ×3 → 404
  - `GET /dump` (gateway) ×3 → 404
  - `GET /mappings` (gateway) ×3 → 404
  - `GET /beans` (gateway) ×3 → 404
  - `GET /jolokia` (gateway) ×3 → 404
  - `GET /api-docs` (gateway) ×3 → 404
  - `GET /actuator/env` (gateway) ×3 → 200
  - `GET /actuator/heapdump` (gateway) ×3 → 200
  - `GET /actuator/threaddump` (gateway) ×3 → 200
  - `GET /actuator/mappings` (gateway) ×3 → 200
  - `GET /actuator/beans` (gateway) ×3 → 200
  - `GET /actuator/configprops` (gateway) ×3 → 200
  - `GET /actuator/loggers` (gateway) ×3 → 200
  - `GET /actuator/jolokia` (gateway) ×3 → 404
  - `GET /actuator/gateway` (gateway) ×3 → 404
  - `GET /` (module-svc-member) ×3 → 404
  - `GET /actuator/gateway/routes` (gateway) ×3 → 200
  - `GET /actuator/refresh` (gateway) ×3 → 405
  - `GET /actuator/shutdown` (gateway) ×3 → 404
  - `GET /swagger-ui/index.html` (gateway) ×3 → 404
  - `GET /swagger-resources` (gateway) ×3 → 404
  - `GET /swagger-resources/configuration/ui` (gateway) ×3 → 404
  - `GET /doc.html` (gateway) ×3 → 404
  - `GET /gateway/actuator/` (gateway) ×3 → 200
  - `GET /module-svc-member/` (gateway) ×3 → 404
  - `GET /module-svc-order/actuator/env` (gateway) ×3 → 404
  - `GET /eureka-server/actuator/env` (gateway) ×3 → 404
  - `GET /lab-does-not-exist-1` (gateway) ×3 → 404
  - `GET /lab-does-not-exist-2` (gateway) ×3 → 404
  - `GET /lab-does-not-exist-3` (gateway) ×3 → 404
  - `GET /actuator/health` (module-svc-member) ×2 → 200
- User-Agent:
  - `spring-actuator-lab-scanner/1.0 (+lab-only; python-urllib)` ×138
  - `kube-probe/1.36` ×4

## 1단계 탐색 — 같은 경로를 브라우저 UA 로 재요청

- 시각: 09:40:52.000 – 09:40:58.079 UTC (6.1초), 요청 48건
- 서버가 본 클라이언트 IP: ['10.233.69.1', '10.233.69.79', '10.233.69.90']
- X-Forwarded-For: ['10.233.69.79']
- 10초 버킷 최다 요청: 48건
- 경로(서비스·메서드·경로 조합 46가지):
  - `GET /actuator/` (gateway) ×2 → 200
  - `GET /actuator/health` (gateway) ×2 → 200
  - `GET /actuator/` (module-svc-member) ×1 → 200
  - `GET /actuator` (gateway) ×1 → 200
  - `GET /actuator/info` (gateway) ×1 → 200
  - `GET /v2/api-docs` (gateway) ×1 → 404
  - `GET /v3/api-docs` (gateway) ×1 → 404
  - `GET /swagger-ui.html` (gateway) ×1 → 404
  - `GET /actuator` (module-svc-member) ×1 → 200
  - `GET /module-svc-member/actuator/` (gateway) ×1 → 200
  - `GET /module-svc-member/actuator` (gateway) ×1 → 200
  - `GET /env` (gateway) ×1 → 404
  - `GET /health` (gateway) ×1 → 404
  - `GET /info` (gateway) ×1 → 404
  - `GET /metrics` (gateway) ×1 → 404
  - `GET /trace` (gateway) ×1 → 404
  - `GET /dump` (gateway) ×1 → 404
  - `GET /actuator/health` (module-svc-member) ×1 → 200
  - `GET /mappings` (gateway) ×1 → 404
  - `GET /beans` (gateway) ×1 → 404
  - `GET /jolokia` (gateway) ×1 → 404
  - `GET /api-docs` (gateway) ×1 → 404
  - `GET /actuator/env` (gateway) ×1 → 200
  - `GET /actuator/heapdump` (gateway) ×1 → 200
  - `GET /actuator/threaddump` (gateway) ×1 → 200
  - `GET /actuator/mappings` (gateway) ×1 → 200
  - `GET /actuator/beans` (gateway) ×1 → 200
  - `GET /actuator/configprops` (gateway) ×1 → 200
  - `GET /actuator/loggers` (gateway) ×1 → 200
  - `GET /actuator/jolokia` (gateway) ×1 → 404
  - `GET /actuator/gateway` (gateway) ×1 → 404
  - `GET /actuator/gateway/routes` (gateway) ×1 → 200
  - `GET /actuator/refresh` (gateway) ×1 → 405
  - `GET /actuator/shutdown` (gateway) ×1 → 404
  - `GET /swagger-ui/index.html` (gateway) ×1 → 404
  - `GET /swagger-resources` (gateway) ×1 → 404
  - `GET /swagger-resources/configuration/ui` (gateway) ×1 → 404
  - `GET /` (module-svc-member) ×1 → 404
  - `GET /doc.html` (gateway) ×1 → 404
  - `GET /gateway/actuator/` (gateway) ×1 → 200
  - `GET /module-svc-member/` (gateway) ×1 → 404
  - `GET /module-svc-order/actuator/env` (gateway) ×1 → 404
  - `GET /eureka-server/actuator/env` (gateway) ×1 → 404
  - `GET /lab-does-not-exist-1` (gateway) ×1 → 404
  - `GET /lab-does-not-exist-2` (gateway) ×1 → 404
  - `GET /lab-does-not-exist-3` (gateway) ×1 → 404
- User-Agent:
  - `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36` ×46
  - `kube-probe/1.36` ×2

## 1단계 탐색 — 실제 스캐너 Nuclei

- 시각: 09:41:03.763 – 09:41:10.868 UTC (7.1초), 요청 310건
- 서버가 본 클라이언트 IP: ['10.233.69.79', '10.233.69.90']
- X-Forwarded-For: ['10.233.69.79']
- 10초 버킷 최다 요청: 281건
- 경로(서비스·메서드·경로 조합 221가지):
  - `GET /` (gateway) ×5 → 404
  - `POST /account` (gateway) ×4 → 404
  - `GET /api/api-docs` (gateway) ×3 → 404
  - `GET /api/swagger-ui.html` (gateway) ×2 → 404
  - `GET /api/swagger.yml` (gateway) ×2 → 404
  - `GET /api-docs/swagger.yaml` (gateway) ×2 → 404
  - `GET /swagger/v1/swagger.json` (gateway) ×2 → 404
  - `GET /api/swagger-ui/swagger.json` (gateway) ×2 → 404
  - `GET /api/api-docs/swagger.yaml` (gateway) ×2 → 404
  - `GET /api/apidocs/swagger.yaml` (gateway) ×2 → 404
  - `GET /api/swagger-ui/swagger.yaml` (gateway) ×2 → 404
  - `GET /api/apidocs/swagger.json` (gateway) ×2 → 404
  - `GET /api/doc.json` (gateway) ×2 → 404
  - `GET /api/swagger-ui/api-docs` (gateway) ×2 → 404
  - `GET /api/swagger/static/index.html` (gateway) ×2 → 404
  - `GET /api/apidocs` (gateway) ×2 → 404
  - `GET /api/swagger` (gateway) ×2 → 404
  - `GET /api/swagger-resources` (gateway) ×2 → 404
  - `GET /api/swagger-resources/restservices/v2/api-docs` (gateway) ×2 → 404
  - `GET /api/__swagger__/` (gateway) ×2 → 404
  - `GET /api/_swagger_/` (gateway) ×2 → 404
  - `GET /api/spec/swagger.json` (gateway) ×2 → 404
  - `GET /__swagger__/` (gateway) ×2 → 404
  - `GET /api/spec/swagger.yaml` (gateway) ×2 → 404
  - `GET /api/swagger/ui/index` (gateway) ×2 → 404
  - `GET /api/v1/swagger-ui/swagger.json` (gateway) ×2 → 404
  - `GET /_swagger_/` (gateway) ×2 → 404
  - `GET /api/v1/swagger-ui/swagger.yaml` (gateway) ×2 → 404
  - `GET /docu` (gateway) ×2 → 404
  - `GET /swagger-resources/restservices/v2/api-docs` (gateway) ×2 → 404
  - `GET /api/swagger_doc.json` (gateway) ×2 → 404
  - `GET /docs/` (gateway) ×2 → 404
  - `GET /docs` (gateway) ×2 → 404
  - `GET /swagger` (gateway) ×2 → 404
  - `GET /api-doc` (gateway) ×2 → 404
  - `GET /doc/` (gateway) ×2 → 404
  - `GET /swagger-ui/springfox.js` (gateway) ×2 → 404
  - `GET /swagger-ui/swagger-ui-standalone-preset.js` (gateway) ×2 → 404
  - `GET /webjars/swagger-ui/index.html` (gateway) ×2 → 404
  - `GET /swagger-ui/swagger-ui/swagger-ui-bundle.js` (gateway) ×2 → 404
  - `GET /webjars/swagger-ui/swagger-ui-bundle.js` (gateway) ×2 → 404
  - `GET /jolokia/read/JMImplementation:type=MBeanServerDelegate/SpecificationName` (gateway) ×2 → 404
  - `GET /api/doc` (gateway) ×2 → 404
  - `GET /actuator/jolokia/read/JMImplementation:type=MBeanServerDelegate/SpecificationVersion` (gateway) ×2 → 404
  - `GET /swagger-ui/swagger-ui.js` (gateway) ×2 → 404
  - `GET /actuator/jolokia/read/JMImplementation:type=MBeanServerDelegate/MBeanServerId` (gateway) ×2 → 404
  - `GET /swagger-ui.html` (gateway) ×2 → 404
  - `GET /wp-content/plugins/embed-swagger/readme.txt` (gateway) ×2 → 404
  - `GET /actuator/jolokia/read/JMImplementation:type=MBeanServerDelegate/SpecificationVendor` (gateway) ×2 → 404
  - `GET /actuator/jolokia/read/JMImplementation:type=MBeanServerDelegate/ImplementationVersion` (gateway) ×2 → 404
- User-Agent:
  - `Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15` ×3
  - `Mozilla/5.0 (Kubuntu; Linux x86_64; rv:122.0) Gecko/20100101 Firefox/122.0` ×3
  - `Mozilla/5.0 (Kubuntu; Linux x86_64; rv:127.0) Gecko/20100101 Firefox/127.0` ×2
  - `Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:123.0) Gecko/20100101 Firefox/123.0` ×2
  - `Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/117.0.0.0 Safari/537.36` ×2
  - `Mozilla/5.0 (Macintosh; Intel Mac OS X 10_14_6) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/79.0.3945.79 Safari/537.36` ×2
  - `Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4.1 Safari/605.3.18` ×2
  - `Mozilla/5.0 (Macintosh; Intel Mac OS X 10_10_3) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/43.0.2357.81 Safari/537.36` ×2

## 2단계 정보 수집

- 시각: 09:44:00.000 – 09:44:04.274 UTC (4.3초), 요청 40건
- 서버가 본 클라이언트 IP: ['10.233.69.1', '10.233.69.79', '10.233.69.90']
- 10초 버킷 최다 요청: 40건
- 경로(서비스·메서드·경로 조합 33가지):
  - `GET /actuator/info` (gateway) ×2 → 200
  - `GET /actuator/env` (gateway) ×2 → 200
  - `GET /actuator/health` (gateway) ×2 → 200
  - `GET /actuator/gateway/routes` (gateway) ×2 → 200
  - `GET /actuator/health` (module-svc-member) ×2 → 200
  - `GET /v2/api-docs` (module-svc-member) ×2 → 200
  - `GET /module-svc-member/v2/api-docs` (gateway) ×2 → 200
  - `GET /actuator/` (module-svc-member) ×1 → 200
  - `GET /actuator/info` (module-svc-member) ×1 → 200
  - `GET /actuator/env` (module-svc-member) ×1 → 200
  - `GET /actuator` (gateway) ×1 → 200
  - `GET /actuator/mappings` (gateway) ×1 → 200
  - `GET /actuator/beans` (gateway) ×1 → 200
  - `GET /actuator/configprops` (gateway) ×1 → 200
  - `GET /actuator/threaddump` (gateway) ×1 → 200
  - `GET /actuator/httptrace` (gateway) ×1 → 404
  - `GET /actuator/loggers` (gateway) ×1 → 200
  - `GET /actuator/metrics` (gateway) ×1 → 200
  - `GET /actuator/conditions` (gateway) ×1 → 200
  - `GET /module-svc-member/actuator/` (gateway) ×1 → 200
  - `GET /module-svc-member/actuator/info` (gateway) ×1 → 200
  - `GET /module-svc-member/actuator/env` (gateway) ×1 → 200
  - `GET /actuator/loggers` (module-svc-member) ×1 → 200
  - `GET /v3/api-docs` (module-svc-member) ×1 → 200
  - `GET /swagger-resources` (module-svc-member) ×1 → 200
  - `GET /swagger-ui.html` (module-svc-member) ×1 → 404
  - `GET /swagger-ui/index.html` (module-svc-member) ×1 → 200
  - `GET /module-svc-member/actuator/health` (gateway) ×1 → 200
  - `GET /module-svc-member/actuator/loggers` (gateway) ×1 → 200
  - `GET /module-svc-member/v3/api-docs` (gateway) ×1 → 200
  - `GET /module-svc-member/swagger-resources` (gateway) ×1 → 200
  - `GET /module-svc-member/swagger-ui.html` (gateway) ×1 → 404
  - `GET /module-svc-member/swagger-ui/index.html` (gateway) ×1 → 200
- User-Agent:
  - `spring-actuator-lab-scanner/1.0 (+lab-only; python-urllib)` ×38
  - `kube-probe/1.36` ×2

## 3단계 탈취 — heapdump

- 시각: 09:44:02.954 – 09:44:05.667 UTC (2.7초), 요청 5건
- 서버가 본 클라이언트 IP: ['10.233.69.79', '10.233.69.90']
- 10초 버킷 최다 요청: 5건
- 경로(서비스·메서드·경로 조합 5가지):
  - `GET /actuator/heapdump` (gateway) ×1 → 200
  - `GET /actuator/heapdump` (module-svc-member) ×1 → 200
  - `GET /module-svc-member/actuator/heapdump` (gateway) ×1 → 200
  - `GET /actuator/env` (module-svc-member) ×1 → 200
  - `GET /module-svc-member/actuator/env` (gateway) ×1 → 200
- User-Agent:
  - `spring-actuator-lab-scanner/1.0 (+lab-only; python-urllib)` ×5

## 4단계 RCE — CVE-2022-22947

- 시각: 09:44:06.653 – 09:44:07.109 UTC (0.5초), 요청 13건
- 서버가 본 클라이언트 IP: ['10.233.69.79']
- 10초 버킷 최다 요청: 13건
- 경로(서비스·메서드·경로 조합 7가지):
  - `GET /actuator/gateway/routes` (gateway) ×4 → 200
  - `POST /actuator/gateway/refresh` (gateway) ×4 → 200
  - `POST /actuator/gateway/routes/lab-nuhayh` (gateway) ×1 → 201
  - `DELETE /actuator/gateway/routes/lab-nuhayh` (gateway) ×1 → 200
  - `POST /actuator/gateway/routes/lab-eureka` (gateway) ×1 → 201
  - `GET /lab-eureka/` (gateway) ×1 → 200
  - `DELETE /actuator/gateway/routes/lab-eureka` (gateway) ×1 → 200
- User-Agent:
  - `spring-actuator-lab-scanner/1.0 (+lab-only; python-urllib)` ×13

## 5단계 내부 서비스 호출

- 시각: 09:44:08.000 – 09:44:08.162 UTC (0.2초), 요청 19건
- 서버가 본 클라이언트 IP: ['10.233.69.79', '10.233.69.90']
- 10초 버킷 최다 요청: 19건
- 경로(서비스·메서드·경로 조합 19가지):
  - `GET /api/members/2` (module-svc-member) ×1 → 200
  - `GET /api/admin/members` (module-svc-member) ×1 → 200
  - `POST /api/auth/login` (module-svc-member) ×1 → 200
  - `GET /api/members/me` (module-svc-member) ×1 → 200
  - `GET /actuator/health` (module-svc-member) ×1 → 200
  - `GET /actuator/info` (module-svc-member) ×1 → 200
  - `GET /actuator/loggers` (module-svc-member) ×1 → 200
  - `GET /module-svc-member/api/members/2` (gateway) ×1 → 200
  - `GET /module-svc-member/api/admin/members` (gateway) ×1 → 200
  - `POST /module-svc-member/api/auth/login` (gateway) ×1 → 200
  - `GET /module-svc-member/api/members/me` (gateway) ×1 → 200
  - `GET /module-svc-member/actuator/health` (gateway) ×1 → 200
  - `GET /module-svc-member/actuator/info` (gateway) ×1 → 200
  - `GET /module-svc-member/actuator/loggers` (gateway) ×1 → 200
  - `GET /module-svc-order/actuator/env` (gateway) ×1 → 404
  - `GET /module-svc-coupon/actuator/env` (gateway) ×1 → 404
  - `GET /module-svc-point/actuator/env` (gateway) ×1 → 404
  - `GET /eureka-server/actuator/env` (gateway) ×1 → 404
  - `GET /config-server/actuator/env` (gateway) ×1 → 404
- User-Agent:
  - `spring-actuator-lab-scanner/1.0 (+lab-only; python-urllib)` ×19

## 4단계 RCE 체인 — env POST + refresh

- 시각: 09:44:09.116 – 09:45:21.394 UTC (72.3초), 요청 9건
- 서버가 본 클라이언트 IP: ['10.233.69.79', '10.233.69.90']
- 10초 버킷 최다 요청: 5건
- 경로(서비스·메서드·경로 조합 6가지):
  - `POST /actuator/env` (module-svc-member) ×2 → 200
  - `POST /module-svc-member/actuator/env` (gateway) ×2 → 200
  - `POST /module-svc-member/actuator/refresh` (gateway) ×2 → 200
  - `POST /actuator/env` (gateway) ×1 → 405
  - `POST /actuator/refresh` (gateway) ×1 → 200
  - `POST /actuator/refresh` (module-svc-member) ×1 → 200
- User-Agent:
  - `spring-actuator-lab-scanner/1.0 (+lab-only; python-urllib)` ×10

## 운영자 대기 (재시작 뒤 경로 정상화 확인)

- 시각: 09:45:54.000 – 09:46:48.095 UTC (54.1초), 요청 13건
- 서버가 본 클라이언트 IP: ['10.233.69.1', '10.233.69.79', '10.233.69.90']
- 10초 버킷 최다 요청: 4건
- 경로(서비스·메서드·경로 조합 2가지):
  - `GET /module-svc-member/actuator/health` (gateway) ×8 → 200,500
  - `GET /actuator/health` (module-svc-member) ×5 → 200
- User-Agent:
  - `spring-actuator-lab-scanner/1.0 (+lab-only; python-urllib)` ×11
  - `kube-probe/1.36` ×4

## 4단계 — jolokia·loggers

- 시각: 09:46:31.000 – 09:46:31.899 UTC (0.9초), 요청 18건
- 서버가 본 클라이언트 IP: ['10.233.69.79', '10.233.69.90']
- 10초 버킷 최다 요청: 18건
- 경로(서비스·메서드·경로 조합 10가지):
  - `POST /actuator/loggers/ROOT` (module-svc-member) ×3 → 204
  - `GET /actuator/info` (module-svc-member) ×3 → 200
  - `POST /module-svc-member/actuator/loggers/ROOT` (gateway) ×3 → 204
  - `GET /module-svc-member/actuator/info` (gateway) ×3 → 200
  - `GET /actuator/jolokia` (module-svc-member) ×1 → 200
  - `GET /actuator/jolokia/read/java.lang:type=Runtime/SystemProperties` (module-svc-member) ×1 → 200
  - `GET /actuator/loggers` (module-svc-member) ×1 → 200
  - `GET /module-svc-member/actuator/jolokia` (gateway) ×1 → 200
  - `GET /module-svc-member/actuator/jolokia/read/java.lang:type=Runtime/SystemProperties` (gateway) ×1 → 200
  - `GET /module-svc-member/actuator/loggers` (gateway) ×1 → 200
- User-Agent:
  - `spring-actuator-lab-scanner/1.0 (+lab-only; python-urllib)` ×16

## 4단계 — shutdown

- 시각: 09:46:31.000 – 09:46:31.956 UTC (1.0초), 요청 2건
- 서버가 본 클라이언트 IP: ['10.233.69.79', '10.233.69.90']
- 10초 버킷 최다 요청: 2건
- 경로(서비스·메서드·경로 조합 2가지):
  - `POST /actuator/shutdown` (module-svc-member) ×1 → 200
  - `POST /module-svc-member/actuator/shutdown` (gateway) ×1 → 200
- User-Agent:
  - `spring-actuator-lab-scanner/1.0 (+lab-only; python-urllib)` ×2

## 정리 — 남은 라우트 삭제

- 시각: 09:46:48.310 – 09:46:48.314 UTC (0.0초), 요청 2건
- 서버가 본 클라이언트 IP: ['10.233.69.79']
- 10초 버킷 최다 요청: 2건
- 경로(서비스·메서드·경로 조합 1가지):
  - `GET /actuator/gateway/routes` (gateway) ×2 → 200
- User-Agent:
  - `spring-actuator-lab-scanner/1.0 (+lab-only; python-urllib)` ×2

## 애플리케이션 로그에 남은 흔적 (접속 로그 제외)

### 애플리케이션 시작 — 5건

- 2026-12-03 09:39:12.852 [gateway] INFO `lab.gateway.GatewayApplication` : Started GatewayApplication in 8.362 seconds (JVM running for 9.429)  ← 단계 밖
- 2026-12-03 09:39:13.057 [eureka-server] INFO `lab.eureka.EurekaServerApplication` : Started EurekaServerApplication in 8.693 seconds (JVM running for 9.648)  ← 단계 밖
- 2026-12-03 09:39:13.471 [module-svc-member] INFO `lab.member.MemberServiceApplication` : Started MemberServiceApplication in 9.183 seconds (JVM running for 10.042)  ← 단계 밖
- 2026-12-03 09:45:33.563 [module-svc-member] INFO `lab.member.MemberServiceApplication` : Started MemberServiceApplication in 8.703 seconds (JVM running for 9.546)  ← kubelet readiness probe (공격과 무관)
- 2026-12-03 09:46:44.987 [module-svc-member] INFO `lab.member.MemberServiceApplication` : Started MemberServiceApplication in 8.095 seconds (JVM running for 8.934)  ← 운영자 대기 (재시작 뒤 경로 정상화 확인)

### Eureka 클라이언트 내림(refresh 와 shutdown 공통) — 12건

- 2026-12-03 09:44:09.279 [gateway] INFO `com.netflix.discovery.DiscoveryClient` : Shutting down DiscoveryClient ...  ← 4단계 RCE 체인 — env POST + refresh
- 2026-12-03 09:44:12.281 [gateway] INFO `com.netflix.discovery.DiscoveryClient` : Unregistering ...  ← 4단계 RCE 체인 — env POST + refresh
- 2026-12-03 09:44:12.291 [gateway] INFO `com.netflix.discovery.DiscoveryClient` : Completed shut down of DiscoveryClient  ← 4단계 RCE 체인 — env POST + refresh
- 2026-12-03 09:44:12.667 [module-svc-member] INFO `com.netflix.discovery.DiscoveryClient` : Shutting down DiscoveryClient ...  ← 4단계 RCE 체인 — env POST + refresh
- 2026-12-03 09:44:13.082 [module-svc-member] INFO `com.netflix.discovery.DiscoveryClient` : Unregistering ...  ← 4단계 RCE 체인 — env POST + refresh
- 2026-12-03 09:44:13.092 [module-svc-member] INFO `com.netflix.discovery.DiscoveryClient` : Completed shut down of DiscoveryClient  ← 4단계 RCE 체인 — env POST + refresh
- 2026-12-03 09:45:18.357 [module-svc-member] INFO `com.netflix.discovery.DiscoveryClient` : Shutting down DiscoveryClient ...  ← 4단계 RCE 체인 — env POST + refresh
- 2026-12-03 09:45:21.359 [module-svc-member] INFO `com.netflix.discovery.DiscoveryClient` : Unregistering ...  ← 4단계 RCE 체인 — env POST + refresh
- 2026-12-03 09:45:21.365 [module-svc-member] INFO `com.netflix.discovery.DiscoveryClient` : Completed shut down of DiscoveryClient  ← 4단계 RCE 체인 — env POST + refresh
- 2026-12-03 09:46:32.481 [module-svc-member] INFO `com.netflix.discovery.DiscoveryClient` : Shutting down DiscoveryClient ...  ← 4단계 — shutdown
- 2026-12-03 09:46:35.484 [module-svc-member] INFO `com.netflix.discovery.DiscoveryClient` : Unregistering ...  ← 4단계 — shutdown
- 2026-12-03 09:46:35.493 [module-svc-member] INFO `com.netflix.discovery.DiscoveryClient` : Completed shut down of DiscoveryClient  ← 4단계 — shutdown

### Eureka 클라이언트 재초기화(refresh 의 흔적) — 17건

- 2026-12-03 09:39:11.374 [gateway] INFO `o.s.c.n.eureka.InstanceInfoFactory` : Setting initial instance status as: STARTING  ← 단계 밖
- 2026-12-03 09:39:11.491 [gateway] INFO `c.n.d.s.r.aws.ConfigClusterResolver` : Resolving eureka endpoints via configuration  ← 단계 밖
- 2026-12-03 09:39:12.066 [module-svc-member] INFO `o.s.c.n.eureka.InstanceInfoFactory` : Setting initial instance status as: STARTING  ← 단계 밖
- 2026-12-03 09:39:12.075 [eureka-server] INFO `o.s.c.n.eureka.InstanceInfoFactory` : Setting initial instance status as: STARTING  ← 단계 밖
- 2026-12-03 09:39:12.181 [module-svc-member] INFO `c.n.d.s.r.aws.ConfigClusterResolver` : Resolving eureka endpoints via configuration  ← 단계 밖
- 2026-12-03 09:44:11.577 [gateway] INFO `c.n.d.s.r.aws.ConfigClusterResolver` : Resolving eureka endpoints via configuration  ← 4단계 RCE 체인 — env POST + refresh
- 2026-12-03 09:44:12.262 [module-svc-member] INFO `c.n.d.s.r.aws.ConfigClusterResolver` : Resolving eureka endpoints via configuration  ← 4단계 RCE 체인 — env POST + refresh
- 2026-12-03 09:44:12.292 [gateway] INFO `o.s.c.n.eureka.InstanceInfoFactory` : Setting initial instance status as: STARTING  ← 4단계 RCE 체인 — env POST + refresh
- 2026-12-03 09:44:12.294 [gateway] INFO `c.n.d.s.r.aws.ConfigClusterResolver` : Resolving eureka endpoints via configuration  ← 4단계 RCE 체인 — env POST + refresh
- 2026-12-03 09:44:13.094 [module-svc-member] INFO `o.s.c.n.eureka.InstanceInfoFactory` : Setting initial instance status as: STARTING  ← 4단계 RCE 체인 — env POST + refresh
- 2026-12-03 09:44:13.095 [module-svc-member] INFO `c.n.d.s.r.aws.ConfigClusterResolver` : Resolving eureka endpoints via configuration  ← 4단계 RCE 체인 — env POST + refresh
- 2026-12-03 09:45:21.366 [module-svc-member] INFO `o.s.c.n.eureka.InstanceInfoFactory` : Setting initial instance status as: STARTING  ← 4단계 RCE 체인 — env POST + refresh
- 2026-12-03 09:45:21.367 [module-svc-member] INFO `c.n.d.s.r.aws.ConfigClusterResolver` : Resolving eureka endpoints via configuration  ← 4단계 RCE 체인 — env POST + refresh
- 2026-12-03 09:45:31.982 [module-svc-member] INFO `o.s.c.n.eureka.InstanceInfoFactory` : Setting initial instance status as: STARTING  ← kubelet readiness probe (공격과 무관)
- 2026-12-03 09:45:32.168 [module-svc-member] INFO `c.n.d.s.r.aws.ConfigClusterResolver` : Resolving eureka endpoints via configuration  ← kubelet readiness probe (공격과 무관)
- 2026-12-03 09:46:43.669 [module-svc-member] INFO `o.s.c.n.eureka.InstanceInfoFactory` : Setting initial instance status as: STARTING  ← 운영자 대기 (재시작 뒤 경로 정상화 확인)
- 2026-12-03 09:46:43.784 [module-svc-member] INFO `c.n.d.s.r.aws.ConfigClusterResolver` : Resolving eureka endpoints via configuration  ← 운영자 대기 (재시작 뒤 경로 정상화 확인)

### 웹 컨테이너 종료(shutdown 의 흔적) — 1건

- 2026-12-03 09:46:32.459 [module-svc-member] INFO `o.apache.catalina.core.StandardService` : Stopping service [Tomcat]  ← 4단계 — shutdown

### Eureka 통신 실패 — 6건

- 2026-12-03 09:44:13.110 [module-svc-member] WARN `c.n.d.s.t.d.RetryableEurekaHttpClient` : Request execution failure with status code 404; retrying on another server if available  ← 4단계 RCE 체인 — env POST + refresh
- 2026-12-03 09:44:13.112 [module-svc-member] INFO `com.netflix.discovery.DiscoveryClient` : DiscoveryClient_MODULE-SVC-MEMBER/module-svc-member-86968548bb-nx7h8:module-svc-member:8080 - was unable to refresh its cache! This periodic background refresh will be retried in 30 seconds. status =  (+스택 트레이스 108줄)  ← 4단계 RCE 체인 — env POST + refresh
- 2026-12-03 09:44:43.127 [module-svc-member] WARN `c.n.d.s.t.d.RetryableEurekaHttpClient` : Request execution failure with status code 404; retrying on another server if available  ← 4단계 RCE 체인 — env POST + refresh
- 2026-12-03 09:44:43.127 [module-svc-member] INFO `com.netflix.discovery.DiscoveryClient` : DiscoveryClient_MODULE-SVC-MEMBER/module-svc-member-86968548bb-nx7h8:module-svc-member:8080 - was unable to refresh its cache! This periodic background refresh will be retried in 30 seconds. status =  (+스택 트레이스 14줄)  ← 4단계 RCE 체인 — env POST + refresh
- 2026-12-03 09:45:13.141 [module-svc-member] WARN `c.n.d.s.t.d.RetryableEurekaHttpClient` : Request execution failure with status code 404; retrying on another server if available  ← 4단계 RCE 체인 — env POST + refresh
- 2026-12-03 09:45:13.141 [module-svc-member] INFO `com.netflix.discovery.DiscoveryClient` : DiscoveryClient_MODULE-SVC-MEMBER/module-svc-member-86968548bb-nx7h8:module-svc-member:8080 - was unable to refresh its cache! This periodic background refresh will be retried in 30 seconds. status =  (+스택 트레이스 14줄)  ← 4단계 RCE 체인 — env POST + refresh

## 로그에 나타난 Eureka 주소

_(애플리케이션 로그에 Eureka 주소가 적힌 줄이 없다)_

