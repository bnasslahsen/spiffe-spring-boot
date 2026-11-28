package io.github.springbootspiffe.swa.agentless.exchange.trust;

/**
 * Supplies PEM-encoded CA certificate(s) to trust in addition to the JDK's own trust store, or {@code null} to trust only the JDK's.
 *
 * @author bnasslahsen
 */
@FunctionalInterface
public interface RootCaProvider {

	byte[] extraRootCaPem();
}
