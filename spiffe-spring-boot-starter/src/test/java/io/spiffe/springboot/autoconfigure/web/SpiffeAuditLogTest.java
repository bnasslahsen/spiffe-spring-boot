package io.spiffe.springboot.autoconfigure.web;

import io.spiffe.spiffeid.SpiffeId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;

import java.util.Optional;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests for {@link SpiffeAuditLog}: one line per caller per minute, sanitized paths.
 *
 * @author bnasslahsen
 */
@ExtendWith(OutputCaptureExtension.class)
class SpiffeAuditLogTest {

    private final AtomicLong now = new AtomicLong();

    private final SpiffeAuditLog audit = new SpiffeAuditLog(this.now::get);

    private static int lines(CapturedOutput output) {
        return output.getOut().split("SPIFFE audit:", -1).length - 1;
    }

    @Test
    @DisplayName("a caller is logged once a minute, however many requests it sends; other callers are logged on their own")
    void oncePerCallerPerMinute(CapturedOutput output) {
        Optional<SpiffeId> b = Optional.of(SpiffeId.parse("spiffe://example.org/b"));
        this.audit.refused("GET", "/orders", b);
        this.audit.refused("GET", "/orders", b);
        this.audit.refused("GET", "/orders", Optional.empty());
        this.audit.refused("GET", "/orders", Optional.empty());
        assertThat(lines(output)).isEqualTo(2);

        this.now.addAndGet(TimeUnit.MINUTES.toNanos(1));
        this.audit.refused("GET", "/orders", b);
        assertThat(lines(output)).isEqualTo(3);
    }

    @Test
    @DisplayName("control characters in the path are replaced and a long path is truncated")
    void sanitizedPath() {
        assertThat(SpiffeAuditLog.sanitize("/a\r\nFAKE LINE\u007f")).isEqualTo("/a??FAKE LINE?");
        assertThat(SpiffeAuditLog.sanitize("/" + "x".repeat(300))).hasSize(203).endsWith("...");
    }
}
