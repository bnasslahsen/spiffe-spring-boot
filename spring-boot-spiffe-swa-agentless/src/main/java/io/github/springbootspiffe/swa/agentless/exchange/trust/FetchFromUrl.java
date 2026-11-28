package io.github.springbootspiffe.swa.agentless.exchange.trust;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Locale;
import java.util.Objects;

import io.github.springbootspiffe.swa.agentless.exchange.SwaIdentityException;

/**
 * Fetches the trust domain's CA bundle from an HTTP(S) URL, freshly on every call.
 *
 * @author bnasslahsen
 */
public final class FetchFromUrl implements RootCaProvider {

	private final URI uri;

	private final Duration timeout;

	private final ResponseParser parser;

	public FetchFromUrl(String url) {
		this(url, Duration.ofSeconds(10), BundleParsers.json());
	}

	public FetchFromUrl(String url, Duration timeout, ResponseParser parser) {
		Objects.requireNonNull(url, "url");
		this.uri = URI.create(url);
		String scheme = this.uri.getScheme();
		// Rejected here, not at first use: a `file:` URL would work but silently source the trust anchor locally.
		if (scheme == null || !(scheme.toLowerCase(Locale.ROOT).equals("http") || scheme.toLowerCase(Locale.ROOT).equals("https"))) {
			throw new IllegalArgumentException("FetchFromUrl permits only http/https URLs; got: " + url);
		}
		this.timeout = Objects.requireNonNull(timeout, "timeout");
		this.parser = Objects.requireNonNull(parser, "parser");
	}

	@Override
	public byte[] extraRootCaPem() {
		HttpRequest request = HttpRequest.newBuilder(this.uri).timeout(this.timeout).GET().build();
		try (HttpClient client = HttpClient.newBuilder().connectTimeout(this.timeout).build()) {
			HttpResponse<byte[]> response = client.send(request, HttpResponse.BodyHandlers.ofByteArray());
			if (response.statusCode() / 100 != 2) {
				throw new SwaIdentityException(
						"CA bundle endpoint " + this.uri + " returned HTTP " + response.statusCode());
			}
			return this.parser.toPem(response.body());
		}
		catch (IOException ex) {
			throw new SwaIdentityException("cannot fetch the SWA CA bundle from " + this.uri, ex);
		}
		catch (InterruptedException ex) {
			Thread.currentThread().interrupt();
			throw new SwaIdentityException("interrupted fetching the SWA CA bundle from " + this.uri, ex);
		}
	}

	@Override
	public String toString() {
		return "FetchFromUrl[" + this.uri + "]";
	}
}
