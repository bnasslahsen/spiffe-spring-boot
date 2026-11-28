package io.github.springbootspiffe.swa.agentless.exchange;

/**
 * Base class for every failure this SDK raises, so a caller that does not care which link in the chain broke can catch one type.
 *
 * @author bnasslahsen
 */
public class SwaIdentityException extends RuntimeException {

	public SwaIdentityException(String message) {
		super(message);
	}

	public SwaIdentityException(String message, Throwable cause) {
		super(message, cause);
	}
}
