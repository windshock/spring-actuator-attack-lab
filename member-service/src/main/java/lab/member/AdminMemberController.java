package lab.member;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

/**
 * "숨겨진" 관리자 API.
 *
 * 화면·메뉴에는 노출되지 않지만 API 문서(/v2/api-docs)에는 그대로 적혀 있고,
 * 인증·인가 검사가 없다. 문서를 통한 대상 선별 → 비인가 호출로 이어지는 흐름을 재현한다.
 */
@RestController
@RequestMapping("/api/admin")
public class AdminMemberController {

    private final SessionStore sessions;

    public AdminMemberController(SessionStore sessions) {
        this.sessions = sessions;
    }

    @GetMapping("/members")
    public List<Member> all() {
        return sessions.allMembers();
    }
}
