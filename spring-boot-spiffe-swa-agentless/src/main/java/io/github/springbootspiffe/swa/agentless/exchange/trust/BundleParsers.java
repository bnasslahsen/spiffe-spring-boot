package io.github.springbootspiffe.swa.agentless.exchange.trust;

import java.nio.charset.StandardCharsets;

/**
 * The two response shapes a CA-bundle endpoint comes in.
 *
 * @author bnasslahsen
 */
public final class BundleParsers {

	private static final ResponseParser PEM = body -> body;

	private static final ResponseParser JSON = BundleParsers::extractBundleField;

	private BundleParsers() {
	}

	/** The body is already raw PEM. Use for endpoints that serve a bundle file directly. */
	public static ResponseParser pem() {
		return PEM;
	}

	/** The body is {@code {"bundle": "-----BEGIN CERTIFICATE-----\n..."}}. */
	public static ResponseParser json() {
		return JSON;
	}

	/** Raw PEM when the body starts with a PEM marker, otherwise the JSON form — so either ?format=pem or the default URL works. */
	public static ResponseParser auto() {
		return body -> new String(body, StandardCharsets.UTF_8).stripLeading().startsWith("-----BEGIN") ? body
				: extractBundleField(body);
	}

	/** Pulls one string field out of a flat JSON object, hand-rolled to avoid a JSON dependency. */
	private static byte[] extractBundleField(byte[] body) {
		String text = new String(body, StandardCharsets.UTF_8);
		int key = text.indexOf("\"bundle\"");
		if (key < 0) {
			throw new IllegalArgumentException(
					"CA bundle response has no \"bundle\" field; body starts: " + preview(text));
		}
		int colon = text.indexOf(':', key + 8);
		int open = colon < 0 ? -1 : text.indexOf('"', colon + 1);
		if (open < 0) {
			throw new IllegalArgumentException("CA bundle response's \"bundle\" field is not a string: " + preview(text));
		}
		StringBuilder value = new StringBuilder();
		for (int i = open + 1; i < text.length(); i++) {
			char c = text.charAt(i);
			if (c == '"') {
				return value.toString().getBytes(StandardCharsets.UTF_8);
			}
			if (c != '\\') {
				value.append(c);
				continue;
			}
			// \n is the escape that matters: a certificate with literal backslash-n newlines won't parse.
			i++;
			if (i >= text.length()) {
				break;
			}
			char esc = text.charAt(i);
			switch (esc) {
				case 'n' -> value.append('\n');
				case 'r' -> value.append('\r');
				case 't' -> value.append('\t');
				case '"', '\\', '/' -> value.append(esc);
				case 'u' -> {
					if (i + 4 >= text.length()) {
						throw new IllegalArgumentException("truncated \\u escape in CA bundle response");
					}
					value.append((char) Integer.parseInt(text.substring(i + 1, i + 5), 16));
					i += 4;
				}
				default -> throw new IllegalArgumentException("unsupported escape \\" + esc + " in CA bundle response");
			}
		}
		throw new IllegalArgumentException("CA bundle response's \"bundle\" string is unterminated");
	}

	private static String preview(String text) {
		return text.length() <= 120 ? text : text.substring(0, 120) + "…";
	}
}
