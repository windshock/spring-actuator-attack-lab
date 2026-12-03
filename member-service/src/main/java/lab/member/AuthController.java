package lab.member;

import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import javax.servlet.http.HttpServletRequest;
import java.util.HashMap;
import java.util.Map;

@RestController
@RequestMapping("/api/auth")
public class AuthController {

    private final SessionStore sessions;

    public AuthController(SessionStore sessions) {
        this.sessions = sessions;
    }

    /** 로그인. 랩에서는 비밀번호 확인 없이 loginId 만으로 세션을 발급한다. */
    @PostMapping("/login")
    public Map<String, Object> login(@RequestBody Map<String, String> body, HttpServletRequest request) {
        Session session = sessions.login(body.get("loginId"), request.getRemoteAddr());
        Map<String, Object> out = new HashMap<>();
        if (session == null) {
            out.put("result", "FAIL");
            out.put("message", "invalid loginId");
        } else {
            out.put("result", "SUCCESS");
            out.put("accessToken", session.getJwt());
            out.put("memberId", session.getMemberId());
        }
        return out;
    }
}
