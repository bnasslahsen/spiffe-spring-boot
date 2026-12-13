package io.spiffe.springboot.autoconfigure.security;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;

import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;

import io.spiffe.provider.SpiffeKeyManager;
import io.spiffe.provider.SpiffeTrustManager;
import io.spiffe.springboot.core.SpiffeIdentitySource;
import io.spiffe.springboot.core.tls.SpiffeIdMatcher;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;

/**
 * Calls a test server over TLS as a workload (with an SVID), as a user (HTTP basic, no certificate), or as nobody.
 *
 * @author bnasslahsen
 */
final class SecurityTestClient {

    private SecurityTestClient() {
    }

    static HttpResponse<String> call(String url, SpiffeIdentitySource trust, SpiffeIdentitySource workload, String basic)
            throws Exception {
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(workload != null ? new KeyManager[] { new SpiffeKeyManager(workload) } : null,
                new TrustManager[] { new SpiffeTrustManager(trust, SpiffeIdMatcher.any()) }, null);
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(url)).GET();
        if (basic != null) {
            request.header("Authorization",
                    "Basic " + Base64.getEncoder().encodeToString(basic.getBytes(StandardCharsets.UTF_8)));
        }
        return HttpClient.newBuilder().sslContext(context).connectTimeout(Duration.ofSeconds(5)).build()
                .send(request.build(), HttpResponse.BodyHandlers.ofString());
    }

    /** The name and roles of an authentication; Spring Security's own factor authorities are left out. */
    static String describe(Authentication authentication) {
        return authentication.getName() + " " + authentication.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority).filter(authority -> authority.startsWith("ROLE_")).sorted().toList();
    }
}
