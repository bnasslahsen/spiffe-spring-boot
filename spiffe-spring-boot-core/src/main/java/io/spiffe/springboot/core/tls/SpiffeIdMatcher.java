package io.spiffe.springboot.core.tls;

import io.spiffe.provider.SpiffeIdVerifier;
import io.spiffe.provider.SpiffeVerificationException;
import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.spiffeid.TrustDomain;

import java.security.cert.X509Certificate;
import java.util.Collection;
import java.util.List;
import java.util.function.Predicate;

/**
 * Decides which peer SPIFFE IDs are acceptable: exact IDs, whole trust domains, or path prefixes ending in /*.
 * <p>
 * Pattern forms:
 * <ul>
 * <li>{@code spiffe://td/exact/path} matches exactly that ID;</li>
 * <li>{@code spiffe://td/prefix/*} matches every ID whose string form starts with {@code spiffe://td/prefix/}, at any
 * depth, but not {@code spiffe://td/prefix} itself;</li>
 * <li>{@code spiffe://td} matches every ID in trust domain {@code td}.</li>
 * </ul>
 * Unlike java-spiffe's {@link SpiffeIdVerifier#acceptIdPrefix}, which also accepts the prefix itself, a
 * {@code prefix/*} pattern only matches IDs below the prefix; list the prefix as an exact ID to accept it too.
 * <p>
 * An empty pattern list matches any ID. A null ID never matches. The matcher only authorizes an ID: it must be applied
 * to an ID whose certificate chain or token signature has already been verified.
 * <p>
 * Instances are immutable and thread-safe.
 *
 * @author bnasslahsen
 */
public final class SpiffeIdMatcher implements Predicate<SpiffeId>, SpiffeIdVerifier {

    private static final String SCHEME = "spiffe://";

    private static final SpiffeIdMatcher ANY = new SpiffeIdMatcher(List.of());

    private final List<String> patterns;

    private final List<Predicate<SpiffeId>> rules;

    private SpiffeIdMatcher(List<String> patterns) {
        this.patterns = List.copyOf(patterns);
        this.rules = this.patterns.stream().map(SpiffeIdMatcher::rule).toList();
    }

    /**
     * Accepts any SPIFFE ID whose chain verified against a trusted bundle.
     * <p>
     * The matcher itself accepts every non-null ID; verifying the chain is the caller's job (for example
     * {@link io.spiffe.provider.SpiffeTrustManager}).
     *
     * @return the shared match-any instance
     */
    public static SpiffeIdMatcher any() {
        return ANY;
    }

    /**
     * Each pattern is spiffe://td/exact/path, spiffe://td/prefix/*, or spiffe://td (the whole trust domain); empty
     * means any.
     * <p>
     * Patterns are validated eagerly, so a misconfiguration fails here rather than at match time. Note that a null or
     * empty collection yields a matcher that accepts every SPIFFE ID.
     *
     * @param patterns the accepted patterns; may be null or empty
     * @return a matcher for the patterns, or {@link #any()} if there are none
     * @throws IllegalArgumentException                     if a pattern is null or does not start with spiffe://
     * @throws io.spiffe.exception.InvalidSpiffeIdException if a pattern is not a valid SPIFFE ID or trust domain
     */
    public static SpiffeIdMatcher of(Collection<String> patterns) {
        if (patterns == null || patterns.isEmpty()) {
            return ANY;
        }
        return new SpiffeIdMatcher(List.copyOf(patterns));
    }

    /**
     * Creates a matcher from patterns given as varargs; see {@link #of(Collection)}.
     *
     * @param patterns the accepted patterns; none means any
     * @return a matcher for the patterns, or {@link #any()} if there are none
     * @throws NullPointerException                         if the array or any of its elements is null
     * @throws IllegalArgumentException                     if a pattern does not start with {@code spiffe://}
     * @throws io.spiffe.exception.InvalidSpiffeIdException if a pattern is not a valid SPIFFE ID or trust domain
     */
    public static SpiffeIdMatcher of(String... patterns) {
        return of(List.of(patterns));
    }

    /**
     * Tells whether this matcher accepts every SPIFFE ID.
     *
     * @return {@code true} if the matcher has no patterns and so accepts any non-null ID
     */
    public boolean isAny() {
        return this.patterns.isEmpty();
    }

    /**
     * Tells whether the given SPIFFE ID is accepted; same as {@link #test(SpiffeId)}.
     *
     * @param id the SPIFFE ID to check; may be null
     * @return {@code true} if a pattern matches (or the matcher accepts any ID), {@code false} otherwise or for null
     */
    public boolean matches(SpiffeId id) {
        return test(id);
    }

    @Override
    public boolean test(SpiffeId id) {
        if (id == null) {
            return false;
        }
        if (isAny()) {
            return true;
        }
        return this.rules.stream().anyMatch(rule -> rule.test(id));
    }

    /**
     * Rejects a TLS peer whose SPIFFE ID does not match, as java-spiffe's trust manager expects.
     *
     * @param spiffeId      the peer's SPIFFE ID
     * @param verifiedChain the peer's chain, already verified against the trust bundle
     * @throws SpiffeVerificationException if {@code spiffeId} does not match
     */
    @Override
    public void verify(SpiffeId spiffeId, X509Certificate[] verifiedChain) throws SpiffeVerificationException {
        if (!matches(spiffeId)) {
            throw new SpiffeVerificationException("peer SPIFFE ID " + spiffeId + " is not " + this);
        }
    }

    private static boolean isTrustDomainOnly(String pattern) {
        return pattern.startsWith(SCHEME) && pattern.indexOf('/', SCHEME.length()) < 0;
    }

    // Parses a pattern once, so an invalid one fails at startup and matching never re-parses it.
    private static Predicate<SpiffeId> rule(String pattern) {
        if (pattern == null || !pattern.startsWith(SCHEME)) {
            throw new IllegalArgumentException("SPIFFE ID pattern must start with spiffe:// — got \"" + pattern + "\"");
        }
        if (isTrustDomainOnly(pattern)) {
            TrustDomain trustDomain = TrustDomain.parse(pattern);
            return id -> id.memberOf(trustDomain);
        }
        if (pattern.endsWith("/*")) {
            String prefix = SpiffeId.parse(pattern.substring(0, pattern.length() - 2)) + "/";
            return id -> id.toString().startsWith(prefix);
        }
        SpiffeId exact = SpiffeId.parse(pattern);
        return exact::equals;
    }

    @Override
    public String toString() {
        return isAny() ? "any SPIFFE ID" : "one of " + this.patterns;
    }
}
