package io.github.springbootspiffe.swa.agentless.exchange;

/**
 * Where the workload's own platform-issued credential comes from — the thing swa-server attests before it will issue an SVID.
 *
 * @author bnasslahsen
 */
public interface WorkloadCredentialSource {

	/** The attestation type this source produces a credential for, as swa-server names it. */
	String identityType();

	/** Mint a fresh credential with the given audience. */
	String credential(String audience);

	/** Who the platform says this workload is, for display — a service account email, typically. */
	default String subject() {
		return null;
	}
}
