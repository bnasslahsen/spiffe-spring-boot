package io.spiffe.springboot.autoconfigure.web;

import io.spiffe.spiffeid.SpiffeId;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;

import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.function.LongSupplier;

/**
 * Audit mode's WARN lines: one per caller per minute, with the path stripped of control characters and truncated.
 *
 * @author bnasslahsen
 */
final class SpiffeAuditLog {

    private static final Log log = LogFactory.getLog(SpiffeAuditLog.class);

    private static final long INTERVAL_NANOS = TimeUnit.MINUTES.toNanos(1);

    private static final int MAX_CALLERS = 10_000;

    private static final int MAX_PATH_LENGTH = 200;

    private static final String NO_SVID = "<no SVID>";

    private final Map<String, Long> lastLogged = new ConcurrentHashMap<>();

    private final LongSupplier nanoTime;

    SpiffeAuditLog() {
        this(System::nanoTime);
    }

    SpiffeAuditLog(LongSupplier nanoTime) {
        this.nanoTime = nanoTime;
    }

    /** Logs a request the allow-list would refuse, unless this caller was already logged within the last minute. */
    void refused(String method, String path, Optional<SpiffeId> peer) {
        String caller = peer.map(SpiffeId::toString).orElse(NO_SVID);
        long now = this.nanoTime.getAsLong();
        Long previous = this.lastLogged.get(caller);
        if (previous != null && now - previous < INTERVAL_NANOS) {
            return;
        }
        if (this.lastLogged.size() >= MAX_CALLERS) {
            this.lastLogged.clear();
        }
        if (previous == null ? this.lastLogged.putIfAbsent(caller, now) != null
                : !this.lastLogged.replace(caller, previous, now)) {
            return;
        }
        String reason = peer.isEmpty() ? "401, a SPIFFE X.509-SVID client certificate is required"
                : "403, SPIFFE ID " + caller + " is not allowed";
        log.warn("SPIFFE audit: " + method + " " + sanitize(path) + " would be refused (" + reason
                + "); allowed because spiffe.mtls.server.mode=audit; this caller is logged at most once a minute");
    }

    static String sanitize(String path) {
        StringBuilder out = new StringBuilder(Math.min(path.length(), MAX_PATH_LENGTH + 3));
        for (int i = 0; i < path.length() && i < MAX_PATH_LENGTH; i++) {
            char c = path.charAt(i);
            out.append(c < 0x20 || c == 0x7f ? '?' : c);
        }
        if (path.length() > MAX_PATH_LENGTH) {
            out.append("...");
        }
        return out.toString();
    }
}
