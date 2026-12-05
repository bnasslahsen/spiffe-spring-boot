package io.spiffe.springboot.autoconfigure.actuate;

import io.spiffe.springboot.core.SpiffeIdentitySource;
import io.spiffe.springboot.core.X509Snapshot;
import org.springframework.boot.actuate.info.Info;
import org.springframework.boot.actuate.info.InfoContributor;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Adds the workload's SPIFFE ID and SVID validity under "spiffe" in /actuator/info; never keys or tokens.
 * <p>
 * The details are the SPIFFE ID, the source type, the SVID {@code notBefore} and {@code expiresAt} instants, and the
 * sorted names of the trust domains in the X.509 bundle set. When no SVID is available yet, the exception thrown by
 * {@link SpiffeIdentitySource#snapshot()} propagates to the caller.
 *
 * @author bnasslahsen
 */
public class SpiffeInfoContributor implements InfoContributor {

    private final SpiffeIdentitySource source;

    /**
     * Creates an info contributor for the given identity source.
     *
     * @param source the workload's identity source
     */
    public SpiffeInfoContributor(SpiffeIdentitySource source) {
        this.source = source;
    }

    @Override
    public void contribute(Info.Builder builder) {
        X509Snapshot snapshot = this.source.snapshot();
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("spiffeId", snapshot.svid().getSpiffeId().toString());
        details.put("source", this.source.sourceType());
        details.put("notBefore", snapshot.issuedAt().toString());
        details.put("expiresAt", snapshot.expiresAt().toString());
        details.put("trustDomains", snapshot.bundles().getBundles().keySet().stream().map(Object::toString).sorted().toList());
        builder.withDetail("spiffe", details);
    }
}
