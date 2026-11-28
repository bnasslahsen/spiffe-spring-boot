package io.github.springbootspiffe.swa.agentless.exchange;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import io.grpc.Status;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The status-to-exception mapping, including the one case that turns on free text.
 *
 * @author bnasslahsen
 */
class GrpcErrorsTest {

	@Test
	@DisplayName("an expired credential is distinguished from an invalid one by the detail")
	void expiredVersusInvalid() {
		assertThat(map(Status.UNAUTHENTICATED.withDescription("token expired at 2026-08-19T10:00:00Z")))
				.isInstanceOf(CredentialExpiredException.class);
		assertThat(map(Status.UNAUTHENTICATED.withDescription("the exp claim is in the past")))
				.isInstanceOf(CredentialExpiredException.class);
		assertThat(map(Status.UNAUTHENTICATED.withDescription("Token has EXPIRED")))
				.as("the match must be case-insensitive; the server's casing is not a contract")
				.isInstanceOf(CredentialExpiredException.class);

		assertThat(map(Status.UNAUTHENTICATED.withDescription("audience mismatch")))
				.isInstanceOf(CredentialInvalidException.class)
				.isNotInstanceOf(CredentialExpiredException.class);
	}

	@Test
	@DisplayName("UNAUTHENTICATED with no description at all is invalid, not expired")
	void emptyDescriptionIsInvalid() {
		// The safe direction: a caller retrying only CredentialExpiredException degrades to "never retry" rather than a retry loop.
		assertThat(map(Status.UNAUTHENTICATED)).isInstanceOf(CredentialInvalidException.class);
	}

	@Test
	@DisplayName("attested and refused is a different exception from failed to attest")
	void permissionDenied() {
		assertThat(map(Status.PERMISSION_DENIED.withDescription("no matching component")))
				.isInstanceOf(IdentityUnauthorizedException.class)
				.hasMessageContaining("no matching component");
	}

	@Test
	@DisplayName("an identity type the server does not implement")
	void notFound() {
		assertThat(map(Status.NOT_FOUND.withDescription("unknown identity type: aws_iam")))
				.isInstanceOf(UnknownIdentityTypeException.class);
	}

	@Test
	@DisplayName("everything else keeps the status code and the cause")
	void otherStatusesKeepTheCode() {
		Throwable mapped = map(Status.UNAVAILABLE.withDescription("io exception"));

		assertThat(mapped).isInstanceOf(SwaServerException.class);
		// The code is what separates "the server refused" from "there was no server" here; the description is usually empty.
		assertThat(mapped).hasMessageContaining("UNAVAILABLE");
		assertThat(mapped.getCause()).isNotNull();

		assertThat(map(Status.DEADLINE_EXCEEDED)).isInstanceOf(SwaServerException.class)
				.hasMessageContaining("DEADLINE_EXCEEDED");
	}

	@Test
	@DisplayName("every mapped exception is a SwaIdentityException, so one catch is enough")
	void oneHierarchy() {
		for (Status status : new Status[] { Status.UNAUTHENTICATED, Status.PERMISSION_DENIED, Status.NOT_FOUND,
				Status.INTERNAL, Status.UNAVAILABLE }) {
			assertThat(map(status)).isInstanceOf(SwaIdentityException.class).isInstanceOf(RuntimeException.class);
		}
	}

	private static SwaIdentityException map(Status status) {
		return GrpcErrors.map(status.asRuntimeException());
	}
}
