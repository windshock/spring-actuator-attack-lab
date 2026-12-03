package lab.member;

import org.springframework.stereotype.Component;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 메모리 위의 합성 회원·세션 저장소.
 *
 * 세션과 JWT를 힙에 들고 있어, /actuator/heapdump 한 번으로 토큰과 개인정보가
 * 함께 덤프되는 상황을 만든다.
 */
@Component
public class SessionStore {

    private final LabSecrets secrets;
    private final Map<Long, Member> members = new LinkedHashMap<>();
    private final Map<String, Session> sessions = new ConcurrentHashMap<>();

    public SessionStore(LabSecrets secrets) {
        this.secrets = secrets;
        seed();
    }

    private void seed() {
        add(1, "labadmin", "관리자", "010-0000-0001", "admin@lab.example", "ADMIN", false);
        add(2, "hong", "홍길동", "010-0000-0002", "hong@lab.example", "GOLD", false);
        add(3, "kim", "김영희", "010-0000-0103", "kim@lab.example", "SILVER", false);
        add(4, "lee", "이철수", "010-0000-0104", "lee@lab.example", "BRONZE", true);

        // 공격자가 로그인하지 않아도 힙에 살아 있는 토큰이 있도록 세션을 미리 만들어 둔다.
        login("labadmin", "10.0.0.10");
        login("hong", "10.0.0.11");
        login("kim", "10.0.0.12");
    }

    private void add(long id, String loginId, String name, String phone, String email, String grade,
                     boolean dormant) {
        members.put(id, new Member(id, loginId, name, phone, email, grade, dormant));
    }

    public synchronized Session login(String loginId, String clientIp) {
        Member member = members.values().stream()
                .filter(m -> m.getLoginId().equals(loginId))
                .findFirst().orElse(null);
        if (member == null) {
            return null;
        }
        long now = System.currentTimeMillis() / 1000;
        Session session = new Session(issueJwt(member, now), member.getId(), clientIp, now);
        sessions.put(session.getJwt(), session);
        return session;
    }

    public Session find(String jwt) {
        return jwt == null ? null : sessions.get(jwt);
    }

    public Member member(long id) {
        return members.get(id);
    }

    public List<Member> allMembers() {
        return new ArrayList<>(members.values());
    }

    private String issueJwt(Member member, long now) {
        String header = base64Url("{\"alg\":\"HS256\",\"typ\":\"JWT\"}".getBytes(StandardCharsets.UTF_8));
        String payload = base64Url(("{\"sub\":\"" + member.getLoginId() + "\",\"mid\":" + member.getId()
                + ",\"iat\":" + now + ",\"exp\":" + (now + 1800) + "}").getBytes(StandardCharsets.UTF_8));
        String signingInput = header + "." + payload;
        return signingInput + "." + hmacSha256(secrets.getJwtSigningKey(), signingInput);
    }

    private static String hmacSha256(String key, String data) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            return base64Url(mac.doFinal(data.getBytes(StandardCharsets.UTF_8)));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String base64Url(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }
}
