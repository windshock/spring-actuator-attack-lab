# 검증 실행(2026-12-03 06:52–07:21 UTC)에서만 관찰된 사례

최종 실행(09:40–09:46 UTC) 전에 스크립트를 검증하며 돌린 실행이다. 최종 실행에서는 다시 나타나지 않은 두 가지가 여기에는 있어서 근거로 남긴다.
로그거 이름 앞의 공백은 줄였다. 시각은 애플리케이션 로그의 UTC 시각이다.

## 1. env POST + refresh 뒤 되돌리기 요청이 404 로 실패한 사례

회원 서비스의 Eureka 주소를 공격자 URL 로 바꾼 뒤(07:16:05) 45초 뒤 게이트웨이로 되돌리기를 시도했더니 404 이었다.
이번 실행에서는 회원 서비스가 실제 Eureka 서버에 재등록되지 않아 게이트웨이 라우트에 쓸 인스턴스가 없었다.
최종 실행에서는 전환 1초 뒤 재등록이 일어나 65초 뒤의 되돌리기가 200 으로 성공했다. 결과는 타이밍에 따라 갈린다.

    [gateway] 2026-12-03 07:16:50.914 INFO [or-http-epoll-4] AUDIT: remote=10.233.69.79 xff="-" method=POST uri="/module-svc-member/actuator/env" status=404 reqBytes=94 respBytes=161 ua="spring-actuator-lab-scanner/1.0 (+lab-only; python-urllib)" ms=1
    [gateway] 2026-12-03 07:16:50.917 INFO [or-http-epoll-1] AUDIT: remote=10.233.69.79 xff="-" method=POST uri="/module-svc-member/actuator/refresh" status=404 reqBytes=0 respBytes=165 ua="spring-actuator-lab-scanner/1.0 (+lab-only; python-urllib)" ms=2
    [gateway] 2026-12-03 07:16:50.976 INFO [or-http-epoll-2] AUDIT: remote=10.233.69.79 xff="-" method=GET uri="/module-svc-member/actuator/health" status=404 reqBytes=- respBytes=164 ua="spring-actuator-lab-scanner/1.0 (+lab-only; python-urllib)" ms=2

## 2. 공격자 서버가 사라진 뒤 애플리케이션 로그에 공격자 URL 이 찍힌 사례

공격자의 가짜 Eureka 서버(리스너)가 응답하던 동안에는 URL 없는 'Request execution failure with status code 404' 경고만 남았다.
리스너가 내려간 뒤(07:17 부터) 30초마다 아래 줄들이 반복됐다(2시간 동안 INFO 456줄, WARN 452줄, 각각 스택 트레이스 포함).

    [module-svc-member] 2026-12-03 07:20:51.198 INFO [freshExecutor-1] o.apache.http.impl.execchain.RetryExec: I/O exception (java.net.SocketException) caught when processing request to {}->http://10.233.69.79:8081: Connection reset
    [module-svc-member] 2026-12-03 07:20:51.198 INFO [tbeatExecutor-0] c.n.d.s.t.d.RedirectingEurekaHttpClient: Request execution error. endpoint=DefaultEndpoint{ serviceUrl='http://10.233.69.79:8081/xstream/} exception=I/O error on PUT request for "http://10.233.69.79:8081/xstream/apps/MODULE-SVC-MEMBER/module-svc-member-
    [module-svc-member] 2026-12-03 07:20:51.199 WARN [tbeatExecutor-0] c.n.d.s.t.d.RetryableEurekaHttpClient: Request execution failed with message: I/O error on PUT request for "http://10.233.69.79:8081/xstream/apps/MODULE-SVC-MEMBER/module-svc-member-f9fbcbcd-5lxwr:module-svc-member:8080": Connection reset; nested except
    [module-svc-member] 2026-12-03 07:20:51.200 INFO [freshExecutor-1] c.n.d.s.t.d.RedirectingEurekaHttpClient: Request execution error. endpoint=DefaultEndpoint{ serviceUrl='http://10.233.69.79:8081/xstream/}, exception=I/O error on GET request for "http://10.233.69.79:8081/xstream/apps/": Connect to 10.233.69.79:8081 [/1
    [module-svc-member] 2026-12-03 07:20:51.200 WARN [freshExecutor-1] c.n.d.s.t.d.RetryableEurekaHttpClient: Request execution failed with message: I/O error on GET request for "http://10.233.69.79:8081/xstream/apps/": Connect to 10.233.69.79:8081 [/10.233.69.79] failed: Connection refused (Connection refused); nested exc
