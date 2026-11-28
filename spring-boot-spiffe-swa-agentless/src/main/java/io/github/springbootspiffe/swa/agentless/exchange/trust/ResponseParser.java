package io.github.springbootspiffe.swa.agentless.exchange.trust;

/**
 * Converts an HTTP response body into PEM bytes.
 *
 * @author bnasslahsen
 */
@FunctionalInterface
public interface ResponseParser {

	byte[] toPem(byte[] responseBody);
}
