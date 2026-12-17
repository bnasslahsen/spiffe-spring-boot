package io.spiffe.springboot.core.tls;

import io.spiffe.provider.SpiffeIdVerifier;
import io.spiffe.provider.SpiffeVerificationException;
import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.spiffeid.TrustDomain;

import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Predicate;
import java.util.function.Supplier;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Decides which peer SPIFFE IDs are acceptable: exact IDs, whole trust domains, or path prefixes ending in /*.
 * <p>
 * Pattern forms:
 * <ul>
 * <li>{@code spiffe://td/exact/path} matches exactly that ID;</li>
 * <li>{@code spiffe://td/prefix/*} matches every ID whose string form starts with {@code spiffe://td/prefix/}, at any
 * depth, but not {@code spiffe://td/prefix} itself;</li>
 * <li>{@code spiffe://td} matches every ID in trust domain {@code td};</li>
 * <li>{@code *} matches every ID, from any trusted bundle: an explicit way to say what an empty list means.</li>
 * </ul>
 * Unlike java-spiffe's {@link SpiffeIdVerifier#acceptIdPrefix}, which also accepts the prefix itself, a
 * {@code prefix/*} pattern only matches IDs below the prefix; list the prefix as an exact ID to accept it too.
 * <p>
 * An empty pattern list matches any ID. A null ID never matches. The matcher only authorizes an ID: it must be applied
 * to an ID whose certificate chain or token signature has already been verified.
 * <p>
 * Instances are thread-safe. One made by {@link #of} is immutable; one made by {@link #refreshing} follows its
 * source of patterns.
 *
 * @author bnasslahsen
 */
public final class SpiffeIdMatcher implements Predicate<SpiffeId>, SpiffeIdVerifier {

    private static final String SCHEME = "spiffe://";

    private static final String ANY_PATTERN = "*";

    private static final SpiffeIdMatcher ANY = new SpiffeIdMatcher(List.of());

    private static final Logger log = Logger.getLogger(SpiffeIdMatcher.class.getName());

    private final List<String> patterns;

    private final List<Predicate<SpiffeId>> rules;

    /** Where a refreshing matcher reads its patterns; {@code null} for a fixed one. */
    private final Supplier<? extends Collection<String>> source;

    /** The fixed matcher a refreshing one currently stands for. */
    private final AtomicReference<SpiffeIdMatcher> current = new AtomicReference<>();

    /** The last patterns a refreshing matcher refused, so that each mistake is logged once. */
    private final AtomicReference<List<String>> refused = new AtomicReference<>();

    private SpiffeIdMatcher(List<String> patterns) {
        this.patterns = List.copyOf(patterns);
        this.rules = this.patterns.stream().map(SpiffeIdMatcher::rule).toList();
        this.source = null;
    }

    private SpiffeIdMatcher(Supplier<? extends Collection<String>> source) {
        this.patterns = List.of();
        this.rules = List.of();
        this.source = source;
        // Invalid patterns fail here, as they do for a fixed matcher.
        this.current.set(of(source.get()));
    }

    /**
     * Returns a matcher that follows a source of patterns, for an allow-list that can change while the application
     * runs, such as a configuration property that is bound again.
     * <p>
     * The source is read on every match, and the patterns are parsed again only when they differ from the last ones.
     * The first patterns are validated here. If later ones are invalid, the matcher keeps the last valid ones and logs
     * a warning: a typing mistake in a refresh neither opens the list nor closes it. Since an empty list accepts any
     * SPIFFE ID, a refresh that empties a non-empty list is refused the same way; only a restart opens a list.
     *
     * @param source supplies the current patterns; {@code null} or empty means any SPIFFE ID
     * @return a matcher for the source's current patterns
     * @throws IllegalArgumentException                     if a first pattern is null, or neither * nor spiffe://...
     * @throws io.spiffe.exception.InvalidSpiffeIdException if a first pattern is not a valid SPIFFE ID or trust domain
     */
    public static SpiffeIdMatcher refreshing(Supplier<? extends Collection<String>> source) {
        return new SpiffeIdMatcher(Objects.requireNonNull(source, "source"));
    }

    /** The fixed matcher to apply now: this one, or for a refreshing matcher the one for the source's patterns. */
    private SpiffeIdMatcher resolve() {
        if (this.source == null) {
            return this;
        }
        SpiffeIdMatcher last = this.current.get();
        Collection<String> read = this.source.get();
        // Compared as they are, without a copy: this runs on every match.
        List<?> seen;
        if (read == null) {
            seen = List.of();
        } else if (read instanceof List<?> list) {
            seen = list;
        } else {
            seen = new ArrayList<>(read);
        }
        if (last.patterns.equals(seen)) {
            return last;
        }
        // A copy that may hold a null, which List.copyOf would refuse before the patterns are validated.
        List<String> now = (read == null) ? List.of() : new ArrayList<>(read);
        if (now.isEmpty() && !last.patterns.isEmpty()) {
            if (!now.equals(this.refused.getAndSet(now))) {
                log.warning(() -> "ignoring the new empty list of allowed SPIFFE IDs, which would widen it; "
                        + "still accepting " + last + ". Restart the application to apply an empty list");
            }
            return last;
        }
        try {
            SpiffeIdMatcher next = of(now);
            this.current.set(next);
            log.info(() -> "allowed SPIFFE IDs changed from " + last + " to " + next);
            return next;
        } catch (RuntimeException ex) {
            if (!now.equals(this.refused.getAndSet(now))) {
                log.log(Level.WARNING, ex, () -> "ignoring the new allowed SPIFFE IDs " + now + ", which are not valid; "
                        + "still accepting " + last);
            }
            return last;
        }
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
     * Each pattern is spiffe://td/exact/path, spiffe://td/prefix/*, spiffe://td (the whole trust domain), or * (any
     * ID); empty means any.
     * <p>
     * Patterns are validated eagerly, so a misconfiguration fails here rather than at match time. Note that a null or
     * empty collection yields a matcher that accepts every SPIFFE ID.
     *
     * @param patterns the accepted patterns; may be null or empty
     * @return a matcher for the patterns, or {@link #any()} if there are none
     * @throws IllegalArgumentException                     if a pattern is null, or neither * nor spiffe://...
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
     * @throws IllegalArgumentException                     if a pattern is neither {@code *} nor {@code spiffe://...}
     * @throws io.spiffe.exception.InvalidSpiffeIdException if a pattern is not a valid SPIFFE ID or trust domain
     */
    public static SpiffeIdMatcher of(String... patterns) {
        return of(List.of(patterns));
    }

    /**
     * Tells whether this matcher accepts every SPIFFE ID.
     *
     * @return {@code true} if the matcher has no patterns, or the {@code *} pattern, and so accepts any non-null ID
     */
    public boolean isAny() {
        List<String> current = resolve().patterns;
        return current.isEmpty() || current.contains(ANY_PATTERN);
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
        SpiffeIdMatcher matcher = resolve();
        if (matcher.patterns.isEmpty()) {
            return true;
        }
        return matcher.rules.stream().anyMatch(rule -> rule.test(id));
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
        if (ANY_PATTERN.equals(pattern)) {
            return id -> true;
        }
        if (pattern == null || !pattern.startsWith(SCHEME)) {
            throw new IllegalArgumentException(
                    "SPIFFE ID pattern must be * or start with spiffe:// — got \"" + pattern + "\"");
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
        SpiffeIdMatcher matcher = resolve();
        return matcher.patterns.isEmpty() ? "any SPIFFE ID" : "one of " + matcher.patterns;
    }
}
