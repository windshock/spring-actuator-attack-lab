package lab.member;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.HashMap;
import java.util.Map;

@RestController
@RequestMapping("/api/members")
public class MemberController {

    private final SessionStore sessions;

    public MemberController(SessionStore sessions) {
        this.sessions = sessions;
    }

    /** 회원 1건 조회. 랩에서는 본인 확인 없이 ID 만으로 조회된다(BOLA 상황 재현). */
    @GetMapping("/{id}")
    public ResponseEntity<Member> get(@PathVariable long id) {
        Member member = sessions.member(id);
        return member == null ? ResponseEntity.notFound().build() : ResponseEntity.ok(member);
    }

    @GetMapping("/me")
    public Map<String, Object> me(@RequestHeader(value = "Authorization", required = false) String authorization) {
        Map<String, Object> out = new HashMap<>();
        Session session = sessions.find(authorization == null ? null : authorization.replaceFirst("^Bearer ", ""));
        if (session == null) {
            out.put("result", "UNAUTHORIZED");
        } else {
            Member member = sessions.member(session.getMemberId());
            out.put("result", "OK");
            out.put("memberId", member.getId());
            out.put("name", member.getName());
            out.put("grade", member.getGrade());
        }
        return out;
    }
}
