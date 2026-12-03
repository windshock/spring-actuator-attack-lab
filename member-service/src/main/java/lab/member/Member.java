package lab.member;

/** 합성 회원 1건. 이름·전화번호·이메일은 모두 가짜 데이터다. */
public class Member {

    private final long id;
    private final String loginId;
    private final String name;
    private final String phone;
    private final String email;
    private final String grade;
    private final boolean dormant;

    public Member(long id, String loginId, String name, String phone, String email, String grade, boolean dormant) {
        this.id = id;
        this.loginId = loginId;
        this.name = name;
        this.phone = phone;
        this.email = email;
        this.grade = grade;
        this.dormant = dormant;
    }

    public long getId() {
        return id;
    }

    public String getLoginId() {
        return loginId;
    }

    public String getName() {
        return name;
    }

    public String getPhone() {
        return phone;
    }

    public String getEmail() {
        return email;
    }

    public String getGrade() {
        return grade;
    }

    public boolean isDormant() {
        return dormant;
    }
}
