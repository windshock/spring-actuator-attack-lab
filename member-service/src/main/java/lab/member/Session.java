package lab.member;

/** 로그인 세션 1건. 발급된 JWT와 클라이언트 정보가 힙에 평문으로 남는다. */
public class Session {

    private final String jwt;
    private final long memberId;
    private final String clientIp;
    private final long createdAt;

    public Session(String jwt, long memberId, String clientIp, long createdAt) {
        this.jwt = jwt;
        this.memberId = memberId;
        this.clientIp = clientIp;
        this.createdAt = createdAt;
    }

    public String getJwt() {
        return jwt;
    }

    public long getMemberId() {
        return memberId;
    }

    public String getClientIp() {
        return clientIp;
    }

    public long getCreatedAt() {
        return createdAt;
    }
}
