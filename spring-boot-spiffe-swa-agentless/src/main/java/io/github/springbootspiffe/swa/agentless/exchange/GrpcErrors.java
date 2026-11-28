package io.github.springbootspiffe.swa.agentless.exchange;

import java.util.Locale;

import io.grpc.Status;
import io.grpc.StatusRuntimeException;

/**
 * Maps a gRPC status onto this SDK's exception hierarchy, on the same rules as the Python SDK.
 *
 * @author bnasslahsen
 */
final class GrpcErrors {

	private static final String[] EXPIRED_MARKERS = { "expired", "exp claim", "token expired" };

	private GrpcErrors() {
	}

	static SwaIdentityException map(StatusRuntimeException ex) {
		Status status = ex.getStatus();
		String detail = status.getDescription() != null ? status.getDescription() : "";
		String lower = detail.toLowerCase(Locale.ROOT);

		if (status.getCode() == Status.Code.UNAUTHENTICATED) {
			for (String marker : EXPIRED_MARKERS) {
				if (lower.contains(marker)) {
					return new CredentialExpiredException(detail);
				}
			}
			return new CredentialInvalidException(detail);
		}
		return switch (status.getCode()) {
			case PERMISSION_DENIED -> new IdentityUnauthorizedException(detail);
			case NOT_FOUND -> new UnknownIdentityTypeException(detail);
			// Everything else keeps the cause, since for UNAVAILABLE/DEADLINE_EXCEEDED the description is usually empty.
			default -> new SwaServerException(status.getCode() + ": " + detail, ex);
		};
	}
}
