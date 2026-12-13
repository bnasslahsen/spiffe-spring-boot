package io.spiffe.springboot.core.tls;

import java.net.Socket;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.CertificateException;
import java.security.cert.CertificateParsingException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.function.Supplier;

import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509ExtendedTrustManager;
import javax.net.ssl.X509TrustManager;

import io.spiffe.bundle.BundleSource;
import io.spiffe.bundle.x509bundle.X509Bundle;
import io.spiffe.provider.SpiffeTrustManager;

/**
 * A trust manager for workloads that cannot move every peer to SPIFFE at once: peers that present an X.509-SVID get
 * the SPIFFE check, and the others get the trust they had before.
 * <p>
 * The peer's leaf certificate decides which rule applies, and the two never mix:
 * <ul>
 * <li>a certificate with a {@code spiffe://} URI SAN is validated by java-spiffe's {@link SpiffeTrustManager}
 * against the trust bundles and the allowed SPIFFE IDs. If that fails the peer is refused; it is never retried
 * against the other trust, so a certificate from another CA cannot claim a SPIFFE ID;</li>
 * <li>any other server certificate is refused, unless {@link Builder#otherServers other servers} are given a trust
 * manager. That one then validates the chain <em>and the host name</em>: a connection whose TLS parameters do not ask
 * for endpoint identification is refused, because without it any certificate of that authority would do;</li>
 * <li>any other client certificate is refused, unless {@link Builder#otherClients other clients} are given a trust
 * manager, typically the certificate authority the callers used before the migration.</li>
 * </ul>
 * {@link Builder#host Host rules} name servers that must present an X.509-SVID with a given SPIFFE ID, whatever the
 * other rules say. They apply when the client gives the TLS layer the name it is connecting to, which HTTP clients
 * do.
 * <p>
 * The manager is consulted on full handshakes only. Unlike a context made by java-spiffe's
 * {@code SpiffeSslContextFactory}, nothing validates a peer again when a TLS session is resumed, so use it through
 * {@link FullHandshakeSslContext}, which does not resume sessions. As a second line, the manager invalidates the
 * session of every handshake it approves, which is enough to stop a JSSE server from resuming it.
 *
 * @author bnasslahsen
 */
public final class CompositeSpiffeTrustManager extends X509ExtendedTrustManager {

    private static final int URI_SAN = 6;

    private final SpiffeTrustManager spiffe;

    private final Map<String, SpiffeTrustManager> hosts;

    private final X509ExtendedTrustManager otherServers;

    private final Supplier<? extends X509TrustManager> otherClients;

    private final String description;

    private CompositeSpiffeTrustManager(Builder builder) {
        this.spiffe = new SpiffeTrustManager(builder.bundles, builder.allowed);
        Map<String, SpiffeTrustManager> rules = new LinkedHashMap<>();
        builder.hosts.forEach((host, allowed) -> rules.put(host, new SpiffeTrustManager(builder.bundles, allowed)));
        this.hosts = rules;
        this.otherServers = builder.otherServers;
        this.otherClients = builder.otherClients;
        this.description = "CompositeSpiffeTrustManager[" + builder.allowed + ", hosts=" + builder.hosts.keySet()
                + ", otherServers=" + (this.otherServers != null) + ", otherClients=" + (this.otherClients != null) + "]";
    }

    /**
     * Starts a trust manager that, until more is added, behaves like {@link SpiffeTrustManager}.
     *
     * @param bundles the X.509 trust bundles, read on every handshake
     * @param allowed the SPIFFE IDs accepted from a peer that presents an X.509-SVID
     * @return a builder
     */
    public static Builder builder(BundleSource<X509Bundle> bundles, SpiffeIdMatcher allowed) {
        return new Builder(bundles, allowed);
    }

    /**
     * Returns the JVM's default trust manager: the certificate authorities of the default trust store, with host name
     * verification when the connection asks for it.
     *
     * @return the default trust manager
     * @throws IllegalStateException if the JVM has none
     */
    public static X509ExtendedTrustManager systemTrust() {
        try {
            TrustManagerFactory factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            factory.init((KeyStore) null);
            for (TrustManager manager : factory.getTrustManagers()) {
                if (manager instanceof X509ExtendedTrustManager extended) {
                    return extended;
                }
            }
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("could not load the JVM default trust manager", ex);
        }
        throw new IllegalStateException("the JVM default trust managers include no X509ExtendedTrustManager");
    }

    @Override
    public void checkServerTrusted(X509Certificate[] chain, String authType, Socket socket) throws CertificateException {
        SSLSocket ssl = (socket instanceof SSLSocket s) ? s : null;
        checkServer(chain, authType, (ssl != null) ? ssl.getHandshakeSession() : null,
                (ssl != null) ? ssl.getSSLParameters() : null,
                other -> other.checkServerTrusted(chain, authType, socket));
    }

    @Override
    public void checkServerTrusted(X509Certificate[] chain, String authType, SSLEngine engine)
            throws CertificateException {
        checkServer(chain, authType, (engine != null) ? engine.getHandshakeSession() : null,
                (engine != null) ? engine.getSSLParameters() : null,
                other -> other.checkServerTrusted(chain, authType, engine));
    }

    @Override
    public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
        // No connection, so no host name: only an X.509-SVID can be accepted here.
        checkServer(chain, authType, null, null, null);
    }

    @Override
    public void checkClientTrusted(X509Certificate[] chain, String authType, Socket socket) throws CertificateException {
        checkClient(chain, authType, (socket instanceof SSLSocket s) ? s.getHandshakeSession() : null,
                other -> other.checkClientTrusted(chain, authType, socket));
    }

    @Override
    public void checkClientTrusted(X509Certificate[] chain, String authType, SSLEngine engine)
            throws CertificateException {
        checkClient(chain, authType, (engine != null) ? engine.getHandshakeSession() : null,
                other -> other.checkClientTrusted(chain, authType, engine));
    }

    @Override
    public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
        checkClient(chain, authType, null, null);
    }

    /**
     * Returns the authorities a server names when it asks for a client certificate: the SPIFFE ones, and those of the
     * trust manager for other clients, if any.
     */
    @Override
    public X509Certificate[] getAcceptedIssuers() {
        List<X509Certificate> issuers = new ArrayList<>(Arrays.asList(this.spiffe.getAcceptedIssuers()));
        if (this.otherClients != null) {
            issuers.addAll(Arrays.asList(this.otherClients.get().getAcceptedIssuers()));
        }
        return issuers.toArray(X509Certificate[]::new);
    }

    private void checkServer(X509Certificate[] chain, String authType, SSLSession session, SSLParameters parameters,
            Delegation delegation) throws CertificateException {
        String host = (session != null) ? normalize(session.getPeerHost()) : null;
        SpiffeTrustManager pinned = hostRule(host);
        if (claimsSpiffeId(chain)) {
            ((pinned != null) ? pinned : this.spiffe).checkServerTrusted(chain, authType);
        } else if (pinned != null) {
            throw new CertificateException(
                    "host '" + host + "' must present an X.509-SVID, but its certificate carries no SPIFFE ID");
        } else if (this.otherServers == null) {
            // Not an X.509-SVID and nothing else is trusted: let java-spiffe say why.
            this.spiffe.checkServerTrusted(chain, authType);
        } else if (delegation == null || parameters == null
                || isBlank(parameters.getEndpointIdentificationAlgorithm())) {
            throw new CertificateException("the server presented no X.509-SVID, and this connection does not verify "
                    + "host names, so its certificate cannot be accepted on the fallback trust");
        } else {
            delegation.to(this.otherServers);
        }
        preventResumption(session);
    }

    private void checkClient(X509Certificate[] chain, String authType, SSLSession session, Delegation delegation)
            throws CertificateException {
        if (this.otherClients == null || claimsSpiffeId(chain)) {
            this.spiffe.checkClientTrusted(chain, authType);
        } else {
            X509TrustManager other = this.otherClients.get();
            if (delegation != null && other instanceof X509ExtendedTrustManager extended) {
                delegation.to(extended);
            } else {
                other.checkClientTrusted(chain, authType);
            }
        }
        preventResumption(session);
    }

    private static void preventResumption(SSLSession session) {
        if (session != null) {
            session.invalidate();
        }
    }

    private SpiffeTrustManager hostRule(String host) {
        if (host == null || this.hosts.isEmpty()) {
            return null;
        }
        SpiffeTrustManager exact = this.hosts.get(host);
        if (exact != null) {
            return exact;
        }
        for (Map.Entry<String, SpiffeTrustManager> rule : this.hosts.entrySet()) {
            // "*.example.org" covers every name below example.org.
            if (rule.getKey().startsWith("*.") && host.endsWith(rule.getKey().substring(1))) {
                return rule.getValue();
            }
        }
        return null;
    }

    /** Whether the leaf says it is an X.509-SVID; whether it really is one is for {@link SpiffeTrustManager}. */
    private static boolean claimsSpiffeId(X509Certificate[] chain) throws CertificateException {
        if (chain == null || chain.length == 0) {
            throw new CertificateException("the peer presented no certificate");
        }
        Collection<List<?>> names;
        try {
            names = chain[0].getSubjectAlternativeNames();
        } catch (CertificateParsingException ex) {
            throw new CertificateException("cannot read the peer's subject alternative names", ex);
        }
        if (names == null) {
            return false;
        }
        for (List<?> name : names) {
            if (name.size() == 2 && Integer.valueOf(URI_SAN).equals(name.get(0))
                    && String.valueOf(name.get(1)).toLowerCase(Locale.ROOT).startsWith("spiffe:")) {
                return true;
            }
        }
        return false;
    }

    private static String normalize(String host) {
        if (isBlank(host)) {
            return null;
        }
        String name = host.trim().toLowerCase(Locale.ROOT);
        return name.endsWith(".") ? name.substring(0, name.length() - 1) : name;
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }

    @Override
    public String toString() {
        return this.description;
    }

    @FunctionalInterface
    private interface Delegation {

        void to(X509ExtendedTrustManager other) throws CertificateException;
    }

    /**
     * Builds a {@link CompositeSpiffeTrustManager}.
     */
    public static final class Builder {

        private final BundleSource<X509Bundle> bundles;

        private final SpiffeIdMatcher allowed;

        private final Map<String, SpiffeIdMatcher> hosts = new LinkedHashMap<>();

        private X509ExtendedTrustManager otherServers;

        private Supplier<? extends X509TrustManager> otherClients;

        private Builder(BundleSource<X509Bundle> bundles, SpiffeIdMatcher allowed) {
            this.bundles = Objects.requireNonNull(bundles, "bundles");
            this.allowed = Objects.requireNonNull(allowed, "allowed");
        }

        /**
         * Requires a server to present an X.509-SVID with one of the given SPIFFE IDs. For that server the rule
         * replaces the general allowed IDs, and no other trust applies.
         *
         * @param host    the host name the client connects to, or {@code *.example.org} for every name below a domain;
         *                not case-sensitive
         * @param allowed the SPIFFE IDs accepted from that host
         * @return this builder
         * @throws IllegalArgumentException if the host is blank
         */
        public Builder host(String host, SpiffeIdMatcher allowed) {
            String name = normalize(host);
            if (name == null) {
                throw new IllegalArgumentException("a host rule needs a host name");
            }
            this.hosts.put(name, Objects.requireNonNull(allowed, "allowed"));
            return this;
        }

        /**
         * Trusts servers that present no X.509-SVID on another trust manager, which must verify the host name; see
         * {@link CompositeSpiffeTrustManager#systemTrust()}.
         *
         * @param trustManager the trust manager for servers without a SPIFFE ID
         * @return this builder
         */
        public Builder otherServers(X509ExtendedTrustManager trustManager) {
            this.otherServers = Objects.requireNonNull(trustManager, "trustManager");
            return this;
        }

        /**
         * Trusts clients that present no X.509-SVID on another trust manager.
         *
         * @param trustManager supplies the trust manager for client certificates without a SPIFFE ID; it is asked on
         *                     each handshake, so it may change over time
         * @return this builder
         */
        public Builder otherClients(Supplier<? extends X509TrustManager> trustManager) {
            this.otherClients = Objects.requireNonNull(trustManager, "trustManager");
            return this;
        }

        /**
         * Builds the trust manager.
         *
         * @return the trust manager
         */
        public CompositeSpiffeTrustManager build() {
            return new CompositeSpiffeTrustManager(this);
        }
    }
}
