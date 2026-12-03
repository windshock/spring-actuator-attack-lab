# Nuclei 템플릿 (발췌)

ProjectDiscovery 의 [nuclei-templates](https://github.com/projectdiscovery/nuclei-templates) 에서
아래 태그 가운데 하나라도 달린 템플릿 60종을 통째로 가져왔다. 로컬 Nuclei v3.3.4 와 함께 쓰던 스냅샷이다.
라이선스는 원 저장소와 같은 MIT 다.

    spring, springboot, actuator, jolokia, eureka, swagger

공격자가 `-tags` 로 대상 기술을 걸어 스캔했을 때 나오는 결과 그대로다.

- 태그에 걸려 들어온 다른 제품 템플릿(graylog, hikvision)까지 포함한다.
- RCE 등 상태를 바꾸는 익스플로잇 템플릿(CVE-2022-22947, CVE-2022-22965, CVE-2018-1273,
  CVE-2018-1000130, springboot-h2-db-rce, jolokia-heap-info-disclosure)도 빼지 않았다.
  이 랩은 합성 데이터만 든 폐기 가능한 환경이라 공격자처럼 전부 돈다.

`scripts/deploy.sh` 가 이 디렉터리를 ConfigMap(`attacker-nuclei-templates`)으로 올리고,
attacker 파드의 `/attack/nuclei-templates` 에 읽기 전용으로 마운트한다.
