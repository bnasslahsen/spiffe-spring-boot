package io.github.springbootspiffe.swa.agentless;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.logging.Level;
import java.util.logging.Logger;

import io.github.springbootspiffe.core.AbstractSpiffeIdentitySource;
import io.github.springbootspiffe.core.SpiffeIdentityException;
import io.github.springbootspiffe.core.X509Snapshot;
import io.github.springbootspiffe.swa.agentless.exchange.AuthenticatedClient;
import io.github.springbootspiffe.swa.agentless.exchange.IdentityExchangeClient;
import io.github.springbootspiffe.swa.agentless.exchange.WorkloadCredentialSource;
import io.github.springbootspiffe.swa.agentless.exchange.trust.RootCaProvider;
import io.spiffe.bundle.jwtbundle.JwtBundle;
import io.spiffe.bundle.jwtbundle.JwtBundleSet;
import io.spiffe.bundle.x509bundle.X509Bundle;
import io.spiffe.bundle.x509bundle.X509BundleSet;
import io.spiffe.spiffeid.TrustDomain;
import io.spiffe.svid.jwtsvid.JwtSvid;
import io.spiffe.svid.x509svid.X509Svid;

/**
 * Identity source for IDIRA SWA with no node agent: exchanges the platform credential for an X.509 SVID, renews it, and mints JWT-SVIDs over mTLS.
 *
 * @author bnasslahsen
 */
public final class SwaAgentlessIdentitySource extends AbstractSpiffeIdentitySource {

	private static final Logger log = Logger.getLogger(SwaAgentlessIdentitySource.class.getName());

	private static final Duration MIN_RENEW = Duration.ofSeconds(5);

	private static final Duration RETRY = Duration.ofSeconds(15);

	/** Everything the source needs beyond the client; jwtBundleUrl may be null. */
	public record Settings(String trustDomain, String credentialAudience, double renewRatio, Duration timeout,
			String jwtBundleUrl, Duration jwtBundleRefresh, Duration jwtRefreshMargin) {
	}

	private final IdentityExchangeClient client;

	private final WorkloadCredentialSource credentials;

	private final RootCaProvider rootCa;

	private final Settings settings;

	private final TrustDomain trustDomain;

	private final AtomicReference<AuthenticatedClient> authenticated = new AtomicReference<>();

	private final ScheduledExecutorService scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
		Thread t = new Thread(r, "spiffe-swa-agentless");
		t.setDaemon(true);
		return t;
	});

	private volatile boolean closed;

	/** Performs the first exchange synchronously, so a refused attestation fails startup rather than the first request. */
	public SwaAgentlessIdentitySource(IdentityExchangeClient client, WorkloadCredentialSource credentials,
			RootCaProvider rootCa, Settings settings) {
		super(settings.jwtRefreshMargin());
		this.client = client;
		this.credentials = credentials;
		this.rootCa = rootCa;
		this.settings = settings;
		this.trustDomain = TrustDomain.parse(settings.trustDomain());
		Instant expiresAt = exchange();
		log.info(() -> "SPIFFE identity " + spiffeId() + " obtained from swa-server " + client.config().serverAddress()
				+ " by agentless " + credentials.identityType() + " exchange");
		scheduleRenewal(expiresAt);
		if (settings.jwtBundleUrl() != null && !settings.jwtBundleUrl().isBlank()) {
			refreshJwtBundles();
			this.scheduler.scheduleWithFixedDelay(this::refreshJwtBundles, settings.jwtBundleRefresh().toMillis(),
					settings.jwtBundleRefresh().toMillis(), TimeUnit.MILLISECONDS);
		}
	}

	@Override
	public String sourceType() {
		return "swa-agentless";
	}

	@Override
	protected JwtSvid doFetchJwtSvid(String audience, String... extraAudiences) {
		Set<String> audiences = new LinkedHashSet<>();
		audiences.add(audience);
		if (extraAudiences != null) {
			audiences.addAll(List.of(extraAudiences));
		}
		AuthenticatedClient current = this.authenticated.get();
		if (current == null) {
			throw new SpiffeIdentityException("no authenticated swa-server session; the last exchange failed");
		}
		String token = current.fetchJwtSvid(new ArrayList<>(audiences)).token();
		try {
			return JwtSvid.parseInsecure(token, new HashSet<>(audiences));
		}
		catch (Exception ex) {
			throw new SpiffeIdentityException("swa-server returned a JWT-SVID that does not parse", ex);
		}
	}

	private Instant exchange() {
		String credential = this.credentials.credential(this.settings.credentialAudience());
		AuthenticatedClient next = this.client.exchangeForMtls(this.credentials.identityType(), credential);
		X509Svid svid = toSpiffeSvid(next.x509Svid());
		X509BundleSet bundles = X509BundleSet.of(List.of(trustBundle()));
		AuthenticatedClient previous = this.authenticated.getAndSet(next);
		publishX509(new X509Snapshot(svid, bundles, Instant.now()));
		if (previous != null) {
			previous.close();
		}
		return svid.getLeaf().getNotAfter().toInstant();
	}

	private void scheduleRenewal(Instant expiresAt) {
		Duration lifetime = Duration.between(Instant.now(), expiresAt);
		Duration delay = Duration.ofMillis((long) (lifetime.toMillis() * this.settings.renewRatio()));
		if (delay.compareTo(MIN_RENEW) < 0) {
			delay = MIN_RENEW;
		}
		schedule(this::renew, delay);
	}

	private void renew() {
		try {
			Instant expiresAt = exchange();
			scheduleRenewal(expiresAt);
		}
		catch (RuntimeException ex) {
			log.log(Level.WARNING, "agentless SVID renewal failed, retrying in " + RETRY, ex);
			schedule(this::renew, RETRY);
		}
	}

	private void refreshJwtBundles() {
		try (HttpClient http = HttpClient.newBuilder().connectTimeout(this.settings.timeout()).build()) {
			HttpResponse<byte[]> response = http.send(HttpRequest.newBuilder(URI.create(this.settings.jwtBundleUrl()))
					.timeout(this.settings.timeout()).GET().build(), HttpResponse.BodyHandlers.ofByteArray());
			if (response.statusCode() / 100 != 2) {
				throw new SpiffeIdentityException("HTTP " + response.statusCode() + " from " + this.settings.jwtBundleUrl());
			}
			publishJwtBundles(JwtBundleSet.of(List.of(JwtBundle.parse(this.trustDomain, response.body()))));
		}
		catch (InterruptedException ex) {
			Thread.currentThread().interrupt();
		}
		catch (Exception ex) {
			log.log(Level.WARNING, "could not refresh JWT bundle from " + this.settings.jwtBundleUrl(), ex);
		}
	}

	private X509Bundle trustBundle() {
		try {
			var certs = CertificateFactory.getInstance("X.509")
					.generateCertificates(new ByteArrayInputStream(this.rootCa.extraRootCaPem()));
			Set<X509Certificate> authorities = new HashSet<>();
			certs.forEach(c -> authorities.add((X509Certificate) c));
			if (authorities.isEmpty()) {
				throw new SpiffeIdentityException("the trust-domain CA bundle is empty");
			}
			return new X509Bundle(this.trustDomain, authorities);
		}
		catch (SpiffeIdentityException ex) {
			throw ex;
		}
		catch (Exception ex) {
			throw new SpiffeIdentityException("cannot read the trust-domain CA bundle for " + this.trustDomain, ex);
		}
	}

	private static X509Svid toSpiffeSvid(io.github.springbootspiffe.swa.agentless.exchange.X509Svid issued) {
		try {
			ByteArrayOutputStream chain = new ByteArrayOutputStream();
			for (X509Certificate cert : issued.certChain()) {
				chain.write(cert.getEncoded());
			}
			return X509Svid.parseRaw(chain.toByteArray(), issued.privateKey().getEncoded());
		}
		catch (Exception ex) {
			throw new SpiffeIdentityException("swa-server issued an X.509 SVID that is not SPIFFE-compliant", ex);
		}
	}

	private void schedule(Runnable task, Duration delay) {
		if (!this.closed) {
			try {
				this.scheduler.schedule(task, delay.toMillis(), TimeUnit.MILLISECONDS);
			}
			catch (java.util.concurrent.RejectedExecutionException ignored) {
				// Closed concurrently.
			}
		}
	}

	@Override
	public void close() {
		if (this.closed) {
			return;
		}
		this.closed = true;
		this.scheduler.shutdownNow();
		shutdownNotifier();
		AuthenticatedClient current = this.authenticated.getAndSet(null);
		if (current != null) {
			current.close();
		}
	}
}
