package io.github.springbootspiffe.swa.agentless.exchange.trust;

import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The JSON envelope a CA-bundle endpoint answers with, and the ways it can be wrong.
 *
 * @author bnasslahsen
 */
class BundleParsersTest {

	private static final String CERT = "-----BEGIN CERTIFICATE-----\nMIIB\nAAAA\n-----END CERTIFICATE-----\n";

	@Test
	@DisplayName("unescapes a PEM body carried in a JSON string")
	void jsonEnvelope() {
		byte[] body = utf8("{\"bundle\":\"" + CERT.replace("\n", "\\n") + "\",\"format\":\"pem\"}");
		assertThat(new String(BundleParsers.json().toPem(body), StandardCharsets.UTF_8)).isEqualTo(CERT);
	}

	@Test
	@DisplayName("handles the remaining escapes a PEM-in-JSON payload can contain")
	void jsonEscapes() {
		byte[] body = utf8("{\"bundle\":\"a\\r\\tb\\\"c\\\\d\\/e\\u0041\"}");
		assertThat(new String(BundleParsers.json().toPem(body), StandardCharsets.UTF_8)).isEqualTo("a\r\tb\"c\\d/eA");
	}

	@Test
	@DisplayName("is not confused by whitespace or by other fields coming first")
	void jsonTolerance() {
		byte[] body = utf8("{\n  \"format\": \"pem\",\n  \"bundle\" : \"x\"\n}");
		assertThat(new String(BundleParsers.json().toPem(body), StandardCharsets.UTF_8)).isEqualTo("x");
	}

	@Test
	@DisplayName("passes a raw PEM body through untouched")
	void pemPassthrough() {
		byte[] body = utf8(CERT);
		assertThat(BundleParsers.pem().toPem(body)).isEqualTo(body);
	}

	@Test
	@DisplayName("names what was wrong rather than returning something empty")
	void malformedPayloads() {
		assertThatThrownBy(() -> BundleParsers.json().toPem(utf8("{\"certificates\":\"x\"}")))
				.isInstanceOf(IllegalArgumentException.class)
				.hasMessageContaining("no \"bundle\" field");

		assertThatThrownBy(() -> BundleParsers.json().toPem(utf8("{\"bundle\": null}")))
				.isInstanceOf(IllegalArgumentException.class)
				.hasMessageContaining("not a string");

		assertThatThrownBy(() -> BundleParsers.json().toPem(utf8("{\"bundle\": \"unterminated")))
				.isInstanceOf(IllegalArgumentException.class)
				.hasMessageContaining("unterminated");

		assertThatThrownBy(() -> BundleParsers.json().toPem(utf8("{\"bundle\": \"\\q\"}")))
				.isInstanceOf(IllegalArgumentException.class)
				.hasMessageContaining("unsupported escape");

		assertThatThrownBy(() -> BundleParsers.json().toPem(utf8("{\"bundle\": \"\\u0")))
				.isInstanceOf(IllegalArgumentException.class)
				.hasMessageContaining("truncated");

		assertThatThrownBy(() -> BundleParsers.json().toPem(utf8("{\"bundle\": \"\\uZZZZ\"}")))
				.isInstanceOf(IllegalArgumentException.class);
	}

	@Test
	@DisplayName("a long body is previewed, not reproduced, in the error")
	void errorPreviewIsBounded() {
		byte[] body = utf8("{\"nope\":\"" + "y".repeat(500) + "\"}");
		assertThatThrownBy(() -> BundleParsers.json().toPem(body))
				.hasMessageContaining("…")
				.satisfies(ex -> assertThat(ex.getMessage().length()).isLessThan(250));
	}

	private static byte[] utf8(String text) {
		return text.getBytes(StandardCharsets.UTF_8);
	}
}
