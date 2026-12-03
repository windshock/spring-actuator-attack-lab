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
        CountingResponse counting = new CountingResponse(response);
        try {
            chain.doFilter(servletRequest, counting);
        } finally {
            audit(request, response, counting.bytes(), start);
        }
    }

    private void audit(HttpServletRequest request, HttpServletResponse response, long responseBytes, long start) {
        String query = request.getQueryString();

        audit.info("remote={} xff=\"{}\" method={} uri=\"{}{}\" status={} reqBytes={} respBytes={} ua=\"{}\" ms={}",
                request.getRemoteAddr(),
                request.getHeader("X-Forwarded-For") == null ? "-" : request.getHeader("X-Forwarded-For"),
                request.getMethod(),
                request.getRequestURI(),
                query == null ? "" : "?" + query,
                response.getStatus(),
                length(request.getContentLengthLong()),
                length(responseBytes),
                request.getHeader("User-Agent") == null ? "-" : request.getHeader("User-Agent"),
                (System.nanoTime() - start) / 1_000_000L);
    }

    private static String length(long value) {
        return value < 0 ? "-" : String.valueOf(value);
    }
}
