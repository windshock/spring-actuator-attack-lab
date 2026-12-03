package lab.member;

import javax.servlet.ServletOutputStream;
import javax.servlet.WriteListener;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpServletResponseWrapper;
import java.io.FilterWriter;
import java.io.IOException;
import java.io.PrintWriter;
import java.io.Writer;
import java.nio.CharBuffer;
import java.nio.charset.Charset;
import java.util.concurrent.atomic.AtomicLong;

/**
 * 실제로 쓴 응답 바이트 수를 세는 응답 래퍼.
 *
 * 서블릿 API 로는 응답의 Content-Length 값을 읽을 수 없고(getter 가 없다), JSON 응답은 아예 길이 없이
 * chunked 로 나가므로 출력 스트림/라이터를 지나가는 바이트를 직접 센다.
 */
final class CountingResponse extends HttpServletResponseWrapper {

    private final AtomicLong bytes = new AtomicLong();
    private ServletOutputStream stream;
    private PrintWriter writer;

    CountingResponse(HttpServletResponse response) {
        super(response);
    }

    long bytes() {
        return bytes.get();
    }

    @Override
    public ServletOutputStream getOutputStream() throws IOException {
        if (writer != null) {
            throw new IllegalStateException("getWriter() has already been called for this response");
        }
        if (stream == null) {
            ServletOutputStream delegate = super.getOutputStream();
            stream = new ServletOutputStream() {
                @Override
                public void write(int b) throws IOException {
                    delegate.write(b);
                    bytes.incrementAndGet();
                }

                @Override
                public void write(byte[] buffer, int offset, int length) throws IOException {
                    delegate.write(buffer, offset, length);
                    bytes.addAndGet(length);
                }

                @Override
                public boolean isReady() {
                    return delegate.isReady();
                }

                @Override
                public void setWriteListener(WriteListener listener) {
                    delegate.setWriteListener(listener);
                }
            };
        }
        return stream;
    }

    @Override
    public PrintWriter getWriter() throws IOException {
        if (stream != null) {
            throw new IllegalStateException("getOutputStream() has already been called for this response");
        }
        if (writer == null) {
            // 컨테이너가 이 라이터에 적용한 인코딩으로 바이트 수를 계산한다.
            String encoding = getCharacterEncoding();
            Charset charset = Charset.forName(encoding == null ? "ISO-8859-1" : encoding);
            Writer delegate = super.getWriter();
            writer = new PrintWriter(new FilterWriter(delegate) {
                @Override
                public void write(int c) throws IOException {
                    out.write(c);
                    count(CharBuffer.wrap(new char[]{(char) c}));
                }

                @Override
                public void write(char[] buffer, int offset, int length) throws IOException {
                    out.write(buffer, offset, length);
                    count(CharBuffer.wrap(buffer, offset, length));
                }

                @Override
                public void write(String text, int offset, int length) throws IOException {
                    char[] buffer = new char[length];
                    text.getChars(offset, offset + length, buffer, 0);
                    write(buffer, 0, length);
                }

                private void count(CharBuffer chars) {
                    bytes.addAndGet(charset.encode(chars).remaining());
                }
            });
        }
        return writer;
    }
}
