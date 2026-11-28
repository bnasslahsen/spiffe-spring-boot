package io.github.springbootspiffe.swa.agentless.exchange;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.List;

import com.google.protobuf.ByteString;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import io.github.springbootspiffe.swa.agentless.proto.spire.JWTSVID;
import io.github.springbootspiffe.swa.agentless.proto.spire.SPIFFEID;
import io.github.springbootspiffe.swa.agentless.proto.identityexchange.ExchangeRequest;
import io.github.springbootspiffe.swa.agentless.proto.identityexchange.ExchangeResponse;
import io.github.springbootspiffe.swa.agentless.proto.identityexchange.ExternalIdentity;
import io.github.springbootspiffe.swa.agentless.proto.identityexchange.JWTParams;
import io.github.springbootspiffe.swa.agentless.proto.identityexchange.X509Params;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The reconstructed messages and the two records built from them.
 *
 * @author bnasslahsen
 */
class SvidModelTest {

	private static final String TRUST_DOMAIN = "askben.cna";

	private static final String PATH = "/gcp/service-account/project-id/prod-w00fo5/name/askben-agent";

	private static final String SPIFFE_ID = "spiffe://" + TRUST_DOMAIN + PATH;

	@Test
	@DisplayName("an ExchangeRequest survives serialization with its oneof intact")
	void exchangeRequestRoundTrip() throws Exception {
		ExchangeRequest request = ExchangeRequest.newBuilder()
				.setIdentity(ExternalIdentity.newBuilder()
						.setType(IdentityTypes.GCP_SERVICE_ACCOUNT)
						.setPayload(ByteString.copyFromUtf8("an-id-token")))
				.setJwtParams(JWTParams.newBuilder().addAudience("aud-1").addAudience("aud-2"))
				.build();

		ExchangeRequest parsed = ExchangeRequest.parseFrom(request.toByteArray());

		assertThat(parsed).isEqualTo(request);
		assertThat(parsed.getIdentity().getType()).isEqualTo("gcp_service_account");
		assertThat(parsed.getIdentity().getPayload().toStringUtf8()).isEqualTo("an-id-token");
		assertThat(parsed.getJwtParams().getAudienceList()).containsExactly("aud-1", "aud-2");
		assertThat(parsed.hasX509Params()).isFalse();
	}

	@Test
	@DisplayName("svid_params is a oneof, so asking for both means asking for the second")
	void svidParamsIsAOneof() {
		ExchangeRequest request = ExchangeRequest.newBuilder()
				.setJwtParams(JWTParams.newBuilder().addAudience("aud"))
				.setX509Params(X509Params.newBuilder().setCsr(ByteString.copyFromUtf8("der")))
				.build();

		assertThat(request.hasJwtParams()).isFalse();
		assertThat(request.hasX509Params()).isTrue();
		assertThat(request.getSvidParamsCase()).isEqualTo(ExchangeRequest.SvidParamsCase.X509_PARAMS);
	}

	@Test
	@DisplayName("an ExchangeResponse with neither svid set is the shape the client must reject")
	void emptyResponseIsDetectable() {
		ExchangeResponse empty = ExchangeResponse.getDefaultInstance();

		assertThat(empty.hasJwtSvid()).isFalse();
		assertThat(empty.hasX509Svid()).isFalse();
	}

	@Test
	@DisplayName("the SPIFFE ID is reassembled with exactly one slash")
	void spiffeIdReassembly() {
		JwtSvid svid = JwtSvid.from(message("header.payload.signature").setExpiresAt(1_700_003_600L)
				.setIssuedAt(1_700_000_000L)
				.build());

		// The path arrives carrying its leading slash; inserting another names an identity nothing has heard of.
		assertThat(svid.spiffeId()).isEqualTo(SPIFFE_ID);
		assertThat(svid.expiresAt()).isEqualTo(Instant.ofEpochSecond(1_700_003_600L));
		assertThat(svid.issuedAt()).isEqualTo(Instant.ofEpochSecond(1_700_000_000L));
		assertThat(svid.hint()).isEmpty();
	}

	@Test
	@DisplayName("a server that leaves expires_at at 0 does not produce an SVID that expired in 1970")
	void timestampsFallBackToTheTokensOwnClaims() {
		// swa-server 1.1.3 leaves both message timestamps unset; trusting them here would make every cache lookup miss forever.
		long exp = Instant.now().plusSeconds(600).getEpochSecond();
		long iat = Instant.now().minusSeconds(60).getEpochSecond();

		JwtSvid svid = JwtSvid.from(message(svidToken(SPIFFE_ID, exp, iat)).build());

		assertThat(svid.expiresAt()).isEqualTo(Instant.ofEpochSecond(exp));
		assertThat(svid.issuedAt()).isEqualTo(Instant.ofEpochSecond(iat));
		assertThat(svid.expiresWithin(Duration.ofSeconds(30))).isFalse();
	}

	@Test
	@DisplayName("the message wins when it is populated — the claims are a fallback, not an override")
	void theMessageWinsWhenItHasSomethingToSay() {
		long exp = Instant.now().plusSeconds(600).getEpochSecond();

		JwtSvid svid = JwtSvid.from(message(svidToken(SPIFFE_ID, exp, exp - 660)).setExpiresAt(1_800_000_000L)
				.setIssuedAt(1_800_000_001L)
				.build());

		assertThat(svid.expiresAt()).isEqualTo(Instant.ofEpochSecond(1_800_000_000L));
		assertThat(svid.issuedAt()).isEqualTo(Instant.ofEpochSecond(1_800_000_001L));
	}

	@Test
	@DisplayName("an already-expired token leaves the timestamps at zero, so the SVID gets renewed")
	void anExpiredTokenIsNotReadable() {
		// io.spiffe's JwtSvid.parseInsecure refuses an expired token outright; here the refusal lands as "no readable expiry", which renews.
		long expired = Instant.now().minusSeconds(600).getEpochSecond();

		JwtSvid svid = JwtSvid.from(message(svidToken(SPIFFE_ID, expired, expired - 60)).build());

		assertThat(svid.expiresAt()).isEqualTo(Instant.EPOCH);
		assertThat(svid.expiresWithin(Duration.ofSeconds(1))).isTrue();
	}

	@Test
	@DisplayName("a token carrying no iat claim is not fatal, whatever the parser thinks of it")
	void aTokenWithNoIssuedAtIsNotFatal() {
		// java-spiffe 0.8.17 throws NullPointerException on a missing iat, which RFC 7519 makes optional — hence TokenClaims catches RuntimeException, not only JwtSvidException.
		long exp = Instant.now().plusSeconds(600).getEpochSecond();
		String noIat = jwt("{\"sub\":\"" + SPIFFE_ID + "\",\"aud\":[\"//iam.googleapis.com/x\"],\"exp\":" + exp + "}");

		JwtSvid svid = JwtSvid.from(message(noIat).build());

		assertThat(svid.expiresAt()).isEqualTo(Instant.EPOCH);
		assertThat(svid.spiffeId()).isEqualTo(SPIFFE_ID);
	}

	@Test
	@DisplayName("an unreadable token leaves the timestamps at zero rather than throwing")
	void anUnreadableTokenIsNotFatal() {
		// Zero means "no usable hint"; throwing here would turn a missing optimisation into a failed exchange.
		assertThat(JwtSvid.from(message("not-a-jwt").build()).expiresAt()).isEqualTo(Instant.EPOCH);
		assertThat(JwtSvid.from(message(jwt("{\"no\":\"timestamps here\"}")).build()).expiresAt())
				.isEqualTo(Instant.EPOCH);
	}

	@Test
	@DisplayName("a token naming a different identity from the message that wrapped it is refused")
	void theTokenAndTheMessageHaveToAgree() {
		// The message is what this SDK reports; the sub claim is what a cloud STS matches an IAM binding against — a disagreement is the finding, not a detail to reconcile.
		long exp = Instant.now().plusSeconds(600).getEpochSecond();
		String somebodyElse = svidToken("spiffe://" + TRUST_DOMAIN + "/somebody-else", exp, exp - 660);

		assertThatThrownBy(() -> JwtSvid.from(message(somebodyElse).build()))
				.isInstanceOf(SwaServerException.class)
				.hasMessageContaining("disagrees")
				.hasMessageContaining("/somebody-else");
	}

	@Test
	@DisplayName("a SPIFFE ID that is not one is refused at issue, not two hops later at STS")
	void aMalformedSpiffeIdIsRefusedAtIssue() {
		assertThatThrownBy(() -> JwtSvid.from(message("t", TRUST_DOMAIN, "//x").build()))
				.isInstanceOf(SwaServerException.class)
				.hasMessageContaining("not valid")
				.hasMessageContaining("empty segments");
		assertThatThrownBy(() -> JwtSvid.from(message("t", TRUST_DOMAIN, "/x/").build()))
				.isInstanceOf(SwaServerException.class)
				.hasMessageContaining("trailing slash");
		assertThatThrownBy(() -> JwtSvid.from(message("t", "ask ben.cna", PATH).build()))
				.isInstanceOf(SwaServerException.class)
				.hasMessageContaining("not valid");
	}

	@Test
	@DisplayName("an uppercase trust domain is refused rather than quietly lowercased")
	void aNonCanonicalSpiffeIdIsRefused() {
		// SpiffeId.parse lowercases this without complaining, but reporting that would name an identity that never presents itself.
		assertThatThrownBy(() -> JwtSvid.from(message("t", "ASKBEN.CNA", PATH).build()))
				.isInstanceOf(SwaServerException.class)
				.hasMessageContaining("canonical")
				.hasMessageContaining("ASKBEN.CNA");
	}

	@Test
	@DisplayName("the token never reaches a log line through toString")
	void tokenIsRedacted() {
		JwtSvid svid = new JwtSvid("header.payload.signature", SPIFFE_ID, Instant.EPOCH, Instant.EPOCH, "");

		assertThat(svid.toString()).doesNotContain("header.payload.signature")
				.contains("<redacted>")
				.contains(SPIFFE_ID);
		assertThat(svid.token()).isEqualTo("header.payload.signature");
	}

	@Test
	@DisplayName("expiresWithin is what a cache asks before reusing an SVID")
	void expiryMargin() {
		JwtSvid fresh = new JwtSvid("t", SPIFFE_ID, Instant.now().plusSeconds(3600), Instant.now(), "");
		JwtSvid nearlyDone = new JwtSvid("t", SPIFFE_ID, Instant.now().plusSeconds(20), Instant.now(), "");

		assertThat(fresh.expiresWithin(Duration.ofMinutes(1))).isFalse();
		assertThat(nearlyDone.expiresWithin(Duration.ofMinutes(1))).isTrue();
	}

	@Test
	@DisplayName("an X.509 SVID with no leaf is not an SVID")
	void x509SvidNeedsALeaf() throws Exception {
		Csr csr = Csr.generate();

		assertThatThrownBy(() -> new X509Svid(SPIFFE_ID, List.of(), csr.privateKey(), Instant.EPOCH))
				.isInstanceOf(IllegalArgumentException.class)
				.hasMessageContaining("no leaf certificate");
	}

	@Test
	@DisplayName("the CSR carries a P-256 key and is parseable as PKCS#10")
	void csrShape() throws Exception {
		Csr csr = Csr.generate();

		assertThat(csr.der()).isNotEmpty();
		assertThat(csr.privateKey().getAlgorithm()).isEqualTo("EC");
		org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequest parsed =
				new org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequest(csr.der());
		assertThat(parsed.getSubject().toString()).isEqualTo("CN=swa-sdk");
		assertThat(parsed.isSignatureValid(new org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder()
				.build(parsed.getPublicKey()))).isTrue();
	}

	private static JWTSVID.Builder message(String token) {
		return message(token, TRUST_DOMAIN, PATH);
	}

	private static JWTSVID.Builder message(String token, String trustDomain, String path) {
		return JWTSVID.newBuilder()
				.setToken(token)
				.setId(SPIFFEID.newBuilder().setTrustDomain(trustDomain).setPath(path));
	}

	/** The claims a JWT-SVID has to carry to be read as one at all: {@code sub}, {@code aud} and {@code exp}. */
	private static String svidToken(String subject, long exp, long iat) {
		return jwt("{\"sub\":\"" + subject + "\",\"aud\":[\"//iam.googleapis.com/x\"],\"exp\":" + exp + ",\"iat\":" + iat
				+ "}");
	}

	/** A JWT's shape, unsigned — including a real JOSE header, because the parser reads that too. */
	private static String jwt(String claims) {
		return segment("{\"alg\":\"RS256\",\"kid\":\"a-key-id\"}") + "." + segment(claims) + ".signature";
	}

	private static String segment(String json) {
		return Base64.getUrlEncoder().withoutPadding().encodeToString(json.getBytes(StandardCharsets.UTF_8));
	}
}
