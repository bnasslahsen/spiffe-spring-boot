package io.github.springbootspiffe.swa.agentless.exchange;

/**
 * The external credential presented for attestation has expired — its {@code exp} claim is in the past.
 *
 * @author bnasslahsen
 */
public class CredentialExpiredException extends SwaIdentityException {

	public CredentialExpiredException(String message) {
		super(message);
	}
}
