package io.github.springbootspiffe.core;

/**
 * Raised when no usable SPIFFE identity can be obtained or verified.
 *
 * @author bnasslahsen
 */
public class SpiffeIdentityException extends RuntimeException {

	public SpiffeIdentityException(String message) {
		super(message);
	}

	public SpiffeIdentityException(String message, Throwable cause) {
		super(message, cause);
	}
}
