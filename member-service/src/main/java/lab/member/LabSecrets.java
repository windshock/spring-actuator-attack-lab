package lab.member;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.context.annotation.Configuration;

/**
 * 설정 파일·환경변수·시스템 속성에서 들어오는 비밀값을 담는 빈.
 * 값은 전부 LAB 전용 합성값이다. /actuator/env 에서는 ****** 로 가려지지만
 * 힙 덤프에는 평문 그대로 남는다는 점을 보여주기 위한 것이다.
 */
@Configuration
@ConfigurationProperties(prefix = "lab.secrets")
public class LabSecrets {

    private String dbHost;
    private String dbUser;
    private String dbPassword;
    private String jwtSigningKey;
    private String cloudAccessKey;
    private String cloudSecretKey;
    private String apiKey;

    public String getDbHost() {
        return dbHost;
    }

    public void setDbHost(String dbHost) {
        this.dbHost = dbHost;
    }

    public String getDbUser() {
        return dbUser;
    }

    public void setDbUser(String dbUser) {
        this.dbUser = dbUser;
    }

    public String getDbPassword() {
        return dbPassword;
    }

    public void setDbPassword(String dbPassword) {
        this.dbPassword = dbPassword;
    }

    public String getJwtSigningKey() {
        return jwtSigningKey;
    }

    public void setJwtSigningKey(String jwtSigningKey) {
        this.jwtSigningKey = jwtSigningKey;
    }

    public String getCloudAccessKey() {
        return cloudAccessKey;
    }

    public void setCloudAccessKey(String cloudAccessKey) {
        this.cloudAccessKey = cloudAccessKey;
    }

    public String getCloudSecretKey() {
        return cloudSecretKey;
    }

    public void setCloudSecretKey(String cloudSecretKey) {
        this.cloudSecretKey = cloudSecretKey;
    }

    public String getApiKey() {
        return apiKey;
    }

    public void setApiKey(String apiKey) {
        this.apiKey = apiKey;
    }
}
