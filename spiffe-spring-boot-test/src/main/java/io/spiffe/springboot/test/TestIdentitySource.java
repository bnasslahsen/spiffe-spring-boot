package io.spiffe.springboot.test;

import io.spiffe.bundle.jwtbundle.JwtBundleSet;
import io.spiffe.springboot.core.AbstractSpiffeIdentitySource;
import io.spiffe.springboot.core.X509Snapshot;
import io.spiffe.svid.jwtsvid.JwtSvid;

import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * An in-memory identity source driven by a TestPki and JwtMinter, with on-demand rotation.
 *
 * @author bnasslahsen
 */
public final class TestIdentitySource extends AbstractSpiffeIdentitySource {

    private final TestPki pki;

    private final String spiffeId;

    private final TestPki[] federated;

    private final JwtMinter minter;

    private final AtomicInteger jwtFetches = new AtomicInteger();

    private volatile boolean closed;

    public TestIdentitySource(TestPki pki, String spiffeId, TestPki... federated) {
        super(Duration.ofSeconds(30));
        this.pki = pki;
        this.spiffeId = spiffeId;
        this.federated = federated;
        this.minter = new JwtMinter(pki.trustDomain().getName());
        publishX509(pki.snapshot(spiffeId, federated));
        publishJwtBundles(JwtBundleSet.of(List.of(this.minter.bundle())));
    }

    /** Issues and publishes a fresh SVID for the same SPIFFE ID. */
    public X509Snapshot rotate() {
        X509Snapshot next = this.pki.snapshot(this.spiffeId, this.federated);
        publishX509(next);
        return next;
    }

    public JwtMinter minter() {
        return this.minter;
    }

    public int jwtFetches() {
        return this.jwtFetches.get();
    }

    public boolean isClosed() {
        return this.closed;
    }

    @Override
    protected JwtSvid doFetchJwtSvid(String audience, String... extraAudiences) {
        this.jwtFetches.incrementAndGet();
        Set<String> audiences = new LinkedHashSet<>();
        audiences.add(audience);
        audiences.addAll(List.of(extraAudiences));
        try {
            return JwtSvid.parseInsecure(this.minter.mint(this.spiffeId, new ArrayList<>(audiences), Duration.ofMinutes(5)),
                    audiences);
        } catch (Exception ex) {
            throw new IllegalStateException(ex);
        }
    }

    @Override
    public String sourceType() {
        return "test";
    }

    @Override
    public void close() {
        this.closed = true;
        shutdownNotifier();
    }
}
