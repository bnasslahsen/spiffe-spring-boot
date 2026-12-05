package io.spiffe.springboot.autoconfigure;

import io.spiffe.springboot.core.SpiffeIdentitySource;
import io.spiffe.springboot.core.tls.SpiffeIdMatcher;
import io.spiffe.springboot.core.tls.SpiffeKeyManager;
import io.spiffe.springboot.core.tls.SpiffeTrustManager;

import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSession;
import javax.net.ssl.TrustManager;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.cert.X509Certificate;
import java.time.Duration;

/**
 * A JDK HttpClient that presents a test workload's SVID; a new client per call so every call is a fresh handshake.
 *
 * @author bnasslahsen
 */
public final class MtlsClientAccess {

    private final SpiffeIdentitySource identity;

    public MtlsClientAccess(SpiffeIdentitySource identity) {
        this.identity = identity;
    }

    public record Result(int status, String body, X509Certificate serverCertificate) {
    }

    public Result get(String url) throws Exception {
        return send(url, true);
    }

    public Result getWithoutCertificate(String url) throws Exception {
        return send(url, false);
    }

    private Result send(String url, boolean presentSvid) throws Exception {
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(presentSvid ? new KeyManager[] { new SpiffeKeyManager(this.identity::snapshot) } : null,
                new TrustManager[] { new SpiffeTrustManager(this.identity::x509Bundles, SpiffeIdMatcher.any()) }, null);
        try (HttpClient client = HttpClient.newBuilder().sslContext(context).connectTimeout(Duration.ofSeconds(5)).build()) {
            HttpResponse<String> response = client.send(HttpRequest.newBuilder(URI.create(url)).GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            SSLSession session = response.sslSession().orElseThrow();
            return new Result(response.statusCode(), response.body(), (X509Certificate) session.getPeerCertificates()[0]);
        }
    }
}
