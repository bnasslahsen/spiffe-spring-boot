package io.github.springbootspiffe.swa.agentless.exchange;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

import io.github.springbootspiffe.swa.agentless.exchange.trust.RootCaProvider;
import io.github.springbootspiffe.swa.agentless.exchange.trust.SpiffeTrust;
import io.grpc.ChannelCredentials;
import io.grpc.Grpc;
import io.grpc.InsecureChannelCredentials;
import io.grpc.ManagedChannel;
import io.grpc.ManagedChannelBuilder;
import io.grpc.TlsChannelCredentials;

/**
 * The two channels this SDK opens, and the settings that are not optional on either.
 *
 * @author bnasslahsen
 */
final class Channels {

	private Channels() {
	}

	/** The {@code Exchange} channel: server-authenticated TLS, no client certificate. */
	static ManagedChannel plain(ClientConfig config) {
		ChannelCredentials credentials = config.tls()
				? TlsChannelCredentials.newBuilder().trustManager(trustManagers(config)).build()
				: InsecureChannelCredentials.create();
		return build(config.serverAddress(), credentials, config);
	}

	/** The {@code FetchJWTSVID} channel: mutual TLS, presenting the X.509 SVID just issued. */
	static ManagedChannel mutualTls(ClientConfig config, X509Svid svid) {
		try {
			ChannelCredentials credentials = TlsChannelCredentials.newBuilder()
					.trustManager(trustManagers(config))
					.keyManager(utf8(svid.certChainPem()), utf8(svid.privateKeyPem()))
					.build();
			return build(config.resolvedMtlsServerAddress(), credentials, config);
		}
		catch (IOException ex) {
			throw new SwaIdentityException("cannot build an mTLS channel from the issued X.509 SVID", ex);
		}
	}

	private static ManagedChannel build(String address, ChannelCredentials credentials, ClientConfig config) {
		ManagedChannelBuilder<?> builder = Grpc.newChannelBuilder(address, credentials);
		if (config.channelCustomizer() != null) {
			// Last, so a caller's explicit choice wins over this SDK's default.
			config.channelCustomizer().accept(builder);
		}
		return builder.build();
	}

	private static javax.net.ssl.TrustManager[] trustManagers(ClientConfig config) {
		// Fetched here, not in ClientConfig, so a bundle endpoint isn't contacted until something dials.
		RootCaProvider provider = config.extraRootCa();
		return SpiffeTrust.trustManagers(config.trustDomain(), config.serverSpiffeId(),
				provider != null ? provider.extraRootCaPem() : null);
	}

	private static ByteArrayInputStream utf8(String pem) {
		return new ByteArrayInputStream(pem.getBytes(StandardCharsets.UTF_8));
	}
}
