package io.github.springbootspiffe.swa.agentless.exchange.trust;

/** Converts an HTTP response body into PEM bytes. */
@FunctionalInterface
public interface ResponseParser {

	byte[] toPem(byte[] responseBody);
}
