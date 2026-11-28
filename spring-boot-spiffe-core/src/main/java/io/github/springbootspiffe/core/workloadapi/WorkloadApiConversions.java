package io.github.springbootspiffe.core.workloadapi;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;

import com.google.protobuf.ByteString;

import io.github.springbootspiffe.core.SpiffeIdentityException;
import io.github.springbootspiffe.core.X509Snapshot;
import io.github.springbootspiffe.core.workloadapi.grpc.Workload;
import io.spiffe.bundle.jwtbundle.JwtBundle;
import io.spiffe.bundle.jwtbundle.JwtBundleSet;
import io.spiffe.bundle.x509bundle.X509Bundle;
import io.spiffe.bundle.x509bundle.X509BundleSet;
import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.spiffeid.TrustDomain;
import io.spiffe.svid.jwtsvid.JwtSvid;
import io.spiffe.svid.x509svid.X509Svid;

/**
 * Turns Workload API protobuf responses into java-spiffe model objects, validating as it goes.
 *
 * @author bnasslahsen
 */
public final class WorkloadApiConversions {

	private WorkloadApiConversions() {
	}

	/** Picks the SVID whose hint matches, or the first one (the agent's default) when no hint is configured. */
	public static X509Snapshot toSnapshot(Workload.X509SVIDResponse response, String hint) {
		if (response.getSvidsCount() == 0) {
			throw new SpiffeIdentityException("Workload API returned no X.509 SVID for this workload");
		}
		Workload.X509SVID chosen = response.getSvids(0);
		if (hint != null && !hint.isBlank()) {
			chosen = response.getSvidsList().stream()
					.filter(s -> hint.equals(s.getHint()))
					.findFirst()
					.orElseThrow(() -> new SpiffeIdentityException("no X.509 SVID with hint \"" + hint + "\""));
		}
		X509Svid svid;
		try {
			svid = X509Svid.parseRaw(chosen.getX509Svid().toByteArray(), chosen.getX509SvidKey().toByteArray(),
					chosen.getHint());
		}
		catch (Exception ex) {
			throw new SpiffeIdentityException("Workload API returned an X.509 SVID that does not parse", ex);
		}
		if (!svid.getSpiffeId().toString().equals(chosen.getSpiffeId().trim())) {
			throw new SpiffeIdentityException("SPIFFE ID in the response (" + chosen.getSpiffeId()
					+ ") differs from the one in the certificate (" + svid.getSpiffeId() + ")");
		}
		List<X509Bundle> bundles = new ArrayList<>();
		TrustDomain own = SpiffeId.parse(chosen.getSpiffeId()).getTrustDomain();
		bundles.add(x509Bundle(own, chosen.getBundle()));
		for (Map.Entry<String, ByteString> federated : response.getFederatedBundlesMap().entrySet()) {
			TrustDomain td = TrustDomain.parse(federated.getKey());
			if (!td.equals(own)) {
				bundles.add(x509Bundle(td, federated.getValue()));
			}
		}
		return new X509Snapshot(svid, X509BundleSet.of(bundles), Instant.now());
	}

	public static JwtBundleSet toJwtBundles(Workload.JWTBundlesResponse response) {
		List<JwtBundle> bundles = new ArrayList<>();
		for (Map.Entry<String, ByteString> entry : response.getBundlesMap().entrySet()) {
			try {
				bundles.add(JwtBundle.parse(TrustDomain.parse(entry.getKey()), entry.getValue().toByteArray()));
			}
			catch (Exception ex) {
				throw new SpiffeIdentityException("Workload API returned a JWT bundle for " + entry.getKey()
						+ " that does not parse", ex);
			}
		}
		return JwtBundleSet.of(bundles);
	}

	public static JwtSvid toJwtSvid(Workload.JWTSVIDResponse response, Set<String> audiences) {
		if (response.getSvidsCount() == 0) {
			throw new SpiffeIdentityException("Workload API returned no JWT-SVID for audiences " + audiences);
		}
		try {
			return JwtSvid.parseInsecure(response.getSvids(0).getSvid(), audiences, response.getSvids(0).getHint());
		}
		catch (Exception ex) {
			throw new SpiffeIdentityException("Workload API returned a JWT-SVID that does not parse", ex);
		}
	}

	private static X509Bundle x509Bundle(TrustDomain td, ByteString der) {
		try {
			return X509Bundle.parse(td, der.toByteArray());
		}
		catch (Exception ex) {
			throw new SpiffeIdentityException("Workload API returned an X.509 bundle for " + td + " that does not parse", ex);
		}
	}
}
