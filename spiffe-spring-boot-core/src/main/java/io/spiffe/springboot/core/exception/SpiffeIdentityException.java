package io.spiffe.springboot.core.exception;

/**
 * Raised when no usable SPIFFE identity can be obtained or verified.
 *
 * @author bnasslahsen
 */
public class SpiffeIdentityException extends RuntimeException {

    /**
     * Creates an exception with the given detail message.
     *
     * @param message the detail message
     */
    public SpiffeIdentityException(String message) {
        super(message);
    }

    /**
     * Creates an exception with the given detail message and cause.
     *
     * @param message the detail message
     * @param cause   the underlying cause
     */
    public SpiffeIdentityException(String message, Throwable cause) {
        super(message, cause);
    }
}
