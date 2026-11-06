package io.github.springbootspiffe.swa.agentless.exchange;

/** The credential failed signature or claims validation — most often the wrong audience, not a bad signature. */
public class CredentialInvalidException extends SwaIdentityException {

	public CredentialInvalidException(String message) {
		super(message);
	}
}
