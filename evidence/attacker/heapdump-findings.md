# heapdump 추출 결과 (LAB 전용 합성 데이터)

## gateway — `GET /actuator/heapdump`

- 크기: 53,160,427 B, 다운로드 483 ms, sha256 `9e6bfc8be16cf4c954b58679b20cdd43d6ec6644c6d6369707aa714e19cbec8a`
- /actuator/env 에서 `******` 로 가려진 민감 키: 0개

| 분류 | 힙 덤프에서 | 값 (LAB 전용 합성값) | 발견 횟수 |
|---|---|---|---|

## module-svc-member — `GET /module-svc-member/actuator/heapdump`

- 크기: 50,512,030 B, 다운로드 682 ms, sha256 `18034b02fcda746ef6d5146d938fb6e724d18086abfd287deaeb62fc4da000e8`
- /actuator/env 에서 `******` 로 가려진 민감 키: 7개
    - `AWS_SECRET_ACCESS_KEY` (출처: systemEnvironment)
    - `DB_PASSWORD` (출처: systemEnvironment)
    - `lab.secrets.api-key` (출처: systemProperties)
    - `lab.secrets.cloud-access-key` (출처: Config resource 'class path resource [application.yml]' via location 'optional:classpath:/')
    - `lab.secrets.cloud-secret-key` (출처: Config resource 'class path resource [application.yml]' via location 'optional:classpath:/')
    - `lab.secrets.db-password` (출처: Config resource 'class path resource [application.yml]' via location 'optional:classpath:/')
    - `lab.secrets.jwt-signing-key` (출처: Config resource 'class path resource [application.yml]' via location 'optional:classpath:/')

| 분류 | 힙 덤프에서 | 값 (LAB 전용 합성값) | 발견 횟수 |
|---|---|---|---|
| 비밀값(LAB-ONLY) | 평문 | `LAB-ONLY-DB-PASSWORD-7f3a9c2e` | 3 |
| 비밀값(LAB-ONLY) | 평문 | `LAB-ONLY-API-KEY-3e4f5a6b7c` | 1 |
| 비밀값(LAB-ONLY) | 평문 | `LAB-ONLY-JWT-HS256-SIGNING-KEY-5d4c3b2a1f` | 1 |
| 클라우드 키(합성) | 평문 | `LABONLYAKIA000000000000` | 4 |
| 클라우드 키(합성) | 평문 | `LABONLYSECRET/00000000000000000000000000` | 3 |
| JWT 세션 토큰 | 평문 | `eyJhbGciOiJIUzI1NiIsInR5…  payload={"sub":"labadmin","mid":1,"iat":1796290749,"exp":1796292549}` | 1 |
| JWT 세션 토큰 | 평문 | `eyJhbGciOiJIUzI1NiIsInR5…  payload={"sub":"hong","mid":2,"iat":1796290749,"exp":1796292549}` | 1 |
| JWT 세션 토큰 | 평문 | `eyJhbGciOiJIUzI1NiIsInR5…  payload={"sub":"kim","mid":3,"iat":1796290749,"exp":1796292549}` | 1 |
| 내부 DB 주소 | 평문 | `lab-mysql.spring-actuator-lab.svc.cluster.local:3306` | 5 |
| 이메일(합성) | 평문 | `admin@lab.example` | 2 |
| 이메일(합성) | 평문 | `lee@lab.example` | 2 |
| 이메일(합성) | 평문 | `kim@lab.example` | 2 |
| 이메일(합성) | 평문 | `hong@lab.example` | 2 |
| 휴대전화번호(합성) | 평문 | `010-0000-0001` | 2 |
| 휴대전화번호(합성) | 평문 | `010-0000-0002` | 2 |
| 휴대전화번호(합성) | 평문 | `010-0000-0103` | 2 |
| 휴대전화번호(합성) | 평문 | `010-0000-0104` | 2 |
| 회원 이름(합성) | 평문 (UTF-16LE 1, UTF-16BE 0) | `홍길동` | 1 |
| 회원 이름(합성) | 평문 (UTF-16LE 1, UTF-16BE 0) | `김영희` | 1 |
| 회원 이름(합성) | 평문 (UTF-16LE 1, UTF-16BE 0) | `이철수` | 1 |
| 회원 이름(합성) | 평문 (UTF-16LE 1, UTF-16BE 0) | `관리자` | 1 |
