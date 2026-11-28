package io.github.springbootspiffe.swa.agentless.exchange;

import io.spiffe.exception.InvalidSpiffeIdException;
import io.spiffe.spiffeid.SpiffeId;
import io.github.springbootspiffe.swa.agentless.proto.spire.SPIFFEID;

/**
 * The one place a {@code SPIFFEID} message becomes the string a cloud IAM binding names.
 *
 * @author bnasslahsen
 */
final class SpiffeIds {

	private SpiffeIds() {
	}

	/** Reassembles the SPIFFE ID from the message, and refuses to return one that is not a valid SPIFFE ID in canonical form. */
	static String reassemble(SPIFFEID id) {
		String reassembled = "spiffe://" + id.getTrustDomain() + id.getPath();
		SpiffeId parsed;
		try {
			parsed = SpiffeId.parse(reassembled);
		}
		catch (InvalidSpiffeIdException ex) {
			throw new SwaServerException("swa-server issued an SVID whose SPIFFE ID is not valid: \"" + reassembled
					+ "\" (trust domain \"" + id.getTrustDomain() + "\", path \"" + id.getPath() + "\") — "
					+ ex.getMessage(), ex);
		}
		if (!parsed.toString().equals(reassembled)) {
			throw new SwaServerException("swa-server issued an SVID whose SPIFFE ID is not in canonical form: \""
					+ reassembled + "\" normalizes to \"" + parsed
					+ "\", and the two would not match the same IAM binding");
		}
		return reassembled;
	}
}
