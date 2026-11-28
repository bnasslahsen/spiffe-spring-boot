package io.github.springbootspiffe.swa.agentless.exchange;

/**
 * The identity types the agentless exchange implements — both Google-issued, both strings rather than an enum.
 *
 * @author bnasslahsen
 */
public final class IdentityTypes {

	/** A Google-signed OIDC ID token for a service account — from the GCE/GKE metadata server or {@code google-auth}. */
	public static final String GCP_SERVICE_ACCOUNT = "gcp_service_account";

	/** The agent identity JWT a Vertex AI Reasoning Engine hands its agent — from the metadata server or {@code AGENT_JWT}. */
	public static final String GEMINI_ENTERPRISE = "gemini_enterprise";

	private IdentityTypes() {
	}
}
