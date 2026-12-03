package lab.gateway;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpHeaders;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.http.server.reactive.ServerHttpResponse;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Mono;

/**
 * 요청 1건당 한 줄짜리 감사 로그(AUDIT).
 *
 * Reactor Netty 기본 access log에는 User-Agent와 X-Forwarded-For가 없어서, 실제 운영에서는
 * 이런 식의 요청 감사 로그를 따로 남기는 경우가 많다. 그 모습을 재현하기 위해 두었다.
 * WebFilter는 actuator 엔드포인트를 포함한 모든 요청을 지난다. (GlobalFilter는 라우팅되는
 * 요청에만 적용되므로 /actuator/** 자체에는 남지 않는다.)
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE)
public class AccessLogFilter implements WebFilter {

    private static final Logger audit = LoggerFactory.getLogger("AUDIT");

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
        long start = System.nanoTime();
        return chain.filter(exchange).doFinally(signal -> audit(exchange, start));
    }

    private void audit(ServerWebExchange exchange, long start) {
        ServerHttpRequest request = exchange.getRequest();
        ServerHttpResponse response = exchange.getResponse();
        HttpHeaders reqHeaders = request.getHeaders();
        HttpHeaders resHeaders = response.getHeaders();
        String query = request.getURI().getRawQuery();
        String remote = request.getRemoteAddress() != null
                ? request.getRemoteAddress().getAddress().getHostAddress() : "-";
        String status = response.getStatusCode() != null
                ? String.valueOf(response.getStatusCode().value()) : "-";

        audit.info("remote={} xff=\"{}\" method={} uri=\"{}{}\" status={} reqBytes={} respBytes={} ua=\"{}\" ms={}",
                remote,
                reqHeaders.getFirst("X-Forwarded-For") == null ? "-" : reqHeaders.getFirst("X-Forwarded-For"),
                request.getMethodValue(),
                request.getURI().getRawPath(),
                query == null ? "" : "?" + query,
                status,
                length(reqHeaders.getContentLength()),
                length(resHeaders.getContentLength()),
                reqHeaders.getFirst("User-Agent") == null ? "-" : reqHeaders.getFirst("User-Agent"),
                (System.nanoTime() - start) / 1_000_000L);
    }

    private static String length(long value) {
        return value < 0 ? "-" : String.valueOf(value);
    }
}
