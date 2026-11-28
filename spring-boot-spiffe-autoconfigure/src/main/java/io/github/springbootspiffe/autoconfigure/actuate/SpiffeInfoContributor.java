package io.github.springbootspiffe.autoconfigure.actuate;

import java.util.LinkedHashMap;
import java.util.Map;

import io.github.springbootspiffe.core.SpiffeIdentitySource;
import io.github.springbootspiffe.core.X509Snapshot;

import org.springframework.boot.actuate.info.Info;
import org.springframework.boot.actuate.info.InfoContributor;

/**
 * Adds the workload's SPIFFE ID and SVID validity under "spiffe" in /actuator/info; never keys or tokens.
 *
 * @author bnasslahsen
 */
public class SpiffeInfoContributor implements InfoContributor {

	private final SpiffeIdentitySource source;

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
