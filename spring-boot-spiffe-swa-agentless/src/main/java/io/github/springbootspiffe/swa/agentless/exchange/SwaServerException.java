package io.github.springbootspiffe.swa.agentless.exchange;

/**
 * Any server-side or transport failure that is not one of the four specific ones.
 *
 * @author bnasslahsen
 */
public class SwaServerException extends SwaIdentityException {

	public SwaServerException(String message) {
		super(message);
	}

	public SwaServerException(String message, Throwable cause) {
		super(message, cause);
	}
}
