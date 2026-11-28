package io.github.springbootspiffe.swa.agentless.exchange;

/**
 * The credential is genuine and was attested, but this identity is not entitled to an SVID from this server group.
 *
 * @author bnasslahsen
 */
public class IdentityUnauthorizedException extends SwaIdentityException {

	public IdentityUnauthorizedException(String message) {
		super(message);
	}
}
