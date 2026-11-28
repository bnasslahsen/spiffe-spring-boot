package io.github.springbootspiffe.core.tls;

import java.net.Socket;
import java.security.Principal;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.util.Objects;
import java.util.function.Supplier;

import javax.net.ssl.SSLEngine;
import javax.net.ssl.X509ExtendedKeyManager;

import io.github.springbootspiffe.core.X509Snapshot;

/**
 * Presents whatever X.509 SVID is current at handshake time, so rotation needs no SSLContext rebuild.
 *
 * @author bnasslahsen
 */
public final class SpiffeKeyManager extends X509ExtendedKeyManager {

	public static final String ALIAS = "spiffe";

	private final Supplier<X509Snapshot> snapshot;

	public SpiffeKeyManager(Supplier<X509Snapshot> snapshot) {
		this.snapshot = Objects.requireNonNull(snapshot, "snapshot");
	}

	@Override
	public String[] getClientAliases(String keyType, Principal[] issuers) {
		return new String[] { ALIAS };
	}

	@Override
	public String chooseClientAlias(String[] keyTypes, Principal[] issuers, Socket socket) {
		return ALIAS;
	}

	@Override
	public String chooseEngineClientAlias(String[] keyTypes, Principal[] issuers, SSLEngine engine) {
		return ALIAS;
	}

	@Override
	public String[] getServerAliases(String keyType, Principal[] issuers) {
		return new String[] { ALIAS };
	}

	@Override
	public String chooseServerAlias(String keyType, Principal[] issuers, Socket socket) {
		return ALIAS;
	}

	@Override
	public String chooseEngineServerAlias(String keyType, Principal[] issuers, SSLEngine engine) {
		return ALIAS;
	}

	@Override
	public X509Certificate[] getCertificateChain(String alias) {
		return ALIAS.equals(alias) ? this.snapshot.get().svid().getChainArray() : null;
	}

	@Override
	public PrivateKey getPrivateKey(String alias) {
		return ALIAS.equals(alias) ? this.snapshot.get().svid().getPrivateKey() : null;
	}
}
