package io.github.springbootspiffe.swa.agentless.exchange;

import java.io.IOException;
import java.net.ConnectException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.UnknownHostException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Objects;

import io.github.springbootspiffe.swa.agentless.exchange.IdentityTypes;
import io.github.springbootspiffe.swa.agentless.exchange.SwaIdentityException;

/**
 * The attestation credential for {@code gcp_service_account}: a Google-signed OIDC ID token for the service account the runtime is running as, from the GCE/GKE metadata server.
 *
 * @author bnasslahsen
 */
public class GcpMetadataCredentialSource implements WorkloadCredentialSource {

	private final String baseUrl;

	private final Duration timeout;

	public GcpMetadataCredentialSource(String baseUrl, Duration timeout) {
		this.baseUrl = Objects.requireNonNull(baseUrl, "baseUrl").replaceAll("/+$", "");
		this.timeout = Objects.requireNonNull(timeout, "timeout");
	}

	@Override
	public String identityType() {
		return IdentityTypes.GCP_SERVICE_ACCOUNT;
	}

	@Override
	public String credential(String audience) {
		if (audience == null || audience.isBlank()) {
			throw new IllegalArgumentException("an audience is required: it is the claim the server group checks");
		}
		// format=full carries instance/pod details as well as the email, which is what makes a refused exchange diagnosable.
		return get("/instance/service-accounts/default/identity?audience="
				+ URLEncoder.encode(audience, StandardCharsets.UTF_8) + "&format=full");
	}

	@Override
	public String subject() {
		return get("/instance/service-accounts/default/email");
	}

	private String get(String path) {
		HttpRequest request = HttpRequest.newBuilder(URI.create(this.baseUrl + path))
				.timeout(this.timeout)
				// Required — its absence is a 403, and it's also what keeps the endpoint unreachable by a tricked browser.
				.header("Metadata-Flavor", "Google")
				.GET()
				.build();
		try (HttpClient client = HttpClient.newBuilder().connectTimeout(this.timeout).build()) {
			HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());
			if (response.statusCode() == 404) {
				// The most common failure: a bare 404 means the pod's ServiceAccount is not bound to a Google service account.
				throw new SwaIdentityException("the metadata server has no identity for this workload (HTTP 404 from "
						+ this.baseUrl + path + "). On GKE this means the ServiceAccount is not annotated with"
						+ " iam.gke.io/gcp-service-account, or the annotated Google service account has no"
						+ " roles/iam.workloadIdentityUser binding for this namespace/name pair.");
			}
			if (response.statusCode() / 100 != 2) {
				throw new SwaIdentityException(
						"metadata server returned HTTP " + response.statusCode() + " for " + path + ": "
								+ response.body());
			}
			return response.body().trim();
		}
		catch (ConnectException | UnknownHostException ex) {
			// Separated from other IOExceptions: this means "not running on Google Cloud", a deployment mistake, not an outage.
			throw new SwaIdentityException("no metadata server at " + this.baseUrl
					+ " — this credential source needs to run on Google Cloud, or spiffe.swa.agentless.metadata-base-url"
					+ " has to point somewhere that answers", ex);
		}
		catch (IOException ex) {
			throw new SwaIdentityException("cannot reach the metadata server at " + this.baseUrl + path, ex);
		}
		catch (InterruptedException ex) {
			Thread.currentThread().interrupt();
			throw new SwaIdentityException("interrupted asking the metadata server for a credential", ex);
		}
	}

	@Override
	public String toString() {
		return "GcpMetadataCredentialSource[" + this.baseUrl + "]";
	}
}
