package lab.member;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

import javax.servlet.Filter;
import javax.servlet.FilterChain;
import javax.servlet.ServletException;
import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;

/**
 * 요청 1건당 한 줄짜리 감사 로그(AUDIT). 게이트웨이의 AccessLogFilter 와 같은 형식이다.
 *
 * 이 로그는 애플리케이션 로거(slf4j)로 남기므로 /actuator/loggers 로 ROOT 를 끄면 사라진다.
 * 반면 Tomcat access log 는 별도 경로라 계속 남는다. 이 차이를 보여주기 위해 두 로그를 함께 둔다.
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE)
public class AccessLogFilter implements Filter {

    private static final Logger audit = LoggerFactory.getLogger("AUDIT");

    @Override
    public void doFilter(ServletRequest servletRequest, ServletResponse servletResponse, FilterChain chain)
            throws IOException, ServletException {
        long start = System.nanoTime();
        HttpServletRequest request = (HttpServletRequest) servletRequest;
        HttpServletResponse response = (HttpServletResponse) servletResponse;
        try {
            chain.doFilter(servletRequest, servletResponse);
        } finally {
            audit(request, response, start);
        }
    }

    private void audit(HttpServletRequest request, HttpServletResponse response, long start) {
        String query = request.getQueryString();
        // 응답 길이는 핸들러가 명시한 값(Content-Length)만 읽을 수 있다. 스트리밍 응답은 -1 이다.
        // 실제 전송 바이트는 Tomcat access log 의 %b 에 남는다.
        int responseLength = response.getContentLength();

        audit.info("remote={} xff=\"{}\" method={} uri=\"{}{}\" status={} reqBytes={} respBytes={} ua=\"{}\" ms={}",
                request.getRemoteAddr(),
                request.getHeader("X-Forwarded-For") == null ? "-" : request.getHeader("X-Forwarded-For"),
                request.getMethod(),
                request.getRequestURI(),
                query == null ? "" : "?" + query,
                response.getStatus(),
                length(request.getContentLengthLong()),
                length(responseLength),
                request.getHeader("User-Agent") == null ? "-" : request.getHeader("User-Agent"),
                (System.nanoTime() - start) / 1_000_000L);
    }

    private static String length(long value) {
        return value < 0 ? "-" : String.valueOf(value);
    }
}
