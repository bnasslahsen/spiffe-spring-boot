package io.github.springbootspiffe.swa.agentless.exchange;

/**
 * The {@code identityType} string is not one the server implements.
 *
 * @author bnasslahsen
 */
public class UnknownIdentityTypeException extends SwaIdentityException {

	public UnknownIdentityTypeException(String message) {
		super(message);
	}
}
