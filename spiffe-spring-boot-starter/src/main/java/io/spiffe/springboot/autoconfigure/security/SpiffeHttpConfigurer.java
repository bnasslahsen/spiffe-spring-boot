package io.spiffe.springboot.autoconfigure.security;

import io.spiffe.spiffeid.SpiffeId;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.core.GrantedAuthority;

import java.util.Collection;
import java.util.Objects;
import java.util.function.Function;

/**
 * Authenticates mTLS callers by their SPIFFE ID in a Spring Security filter chain, in one line.
 *
 * <pre>{@code
 * @Bean
 * SecurityFilterChain security(HttpSecurity http) throws Exception {
 *     return http
 *         .with(SpiffeHttpConfigurer.spiffe(), Customizer.withDefaults())
 *         .authorizeHttpRequests(requests -> requests
 *             .requestMatchers("/admin/**").access(hasSpiffeId("spiffe://example.org/ns/ops/*"))
 *             .anyRequest().authenticated())
 *         .build();
 * }
 * }</pre>
 *
 * It configures X.509 authentication for this chain only: the principal is read from the client certificate's SPIFFE
 * ID, so {@code Authentication.getName()} is the SPIFFE ID, and the caller is granted {@value #DEFAULT_AUTHORITY}
 * unless {@link #authorities} says otherwise. Nothing is looked up: there is no user store for workloads, and no
 * {@code UserDetailsService} bean is added to the application, so an existing login (form, HTTP basic, OAuth2) keeps
 * its own users.
 * <p>
 * A request without a client certificate, or with one that is not an X.509-SVID, is simply not authenticated by this
 * configurer and goes on to the chain's other authentication mechanisms. The certificate chain itself is verified by
 * the TLS layer ({@code server.ssl.bundle=spiffe} with {@code server.ssl.client-auth=want} or {@code need}), not here.
 *
 * @author bnasslahsen
 */
public final class SpiffeHttpConfigurer extends AbstractHttpConfigurer<SpiffeHttpConfigurer, HttpSecurity> {

    /** The authority granted to every authenticated workload by default. */
    public static final String DEFAULT_AUTHORITY = "ROLE_WORKLOAD";

    private Function<SpiffeId, Collection<? extends GrantedAuthority>> authorities = SpiffeWorkloadUsers
            .fixed(DEFAULT_AUTHORITY);

    private SpiffeHttpConfigurer() {
    }

    /**
     * Creates the configurer, for {@code http.with(spiffe(), Customizer.withDefaults())}.
     *
     * @return a new configurer
     */
    public static SpiffeHttpConfigurer spiffe() {
        return new SpiffeHttpConfigurer();
    }

    /**
     * Grants every authenticated workload these authorities, in place of {@value #DEFAULT_AUTHORITY}.
     *
     * @param authorities the authorities, such as {@code "ROLE_SERVICE"}; none grants nothing
     * @return this configurer
     */
    public SpiffeHttpConfigurer authorities(String... authorities) {
        this.authorities = SpiffeWorkloadUsers.fixed(authorities);
        return this;
    }

    /**
     * Derives a workload's authorities from its SPIFFE ID, for example a role per namespace.
     *
     * @param authorities the mapping, called on each authentication with the caller's SPIFFE ID
     * @return this configurer
     */
    public SpiffeHttpConfigurer authorities(Function<SpiffeId, Collection<? extends GrantedAuthority>> authorities) {
        this.authorities = Objects.requireNonNull(authorities, "authorities");
        return this;
    }

    @Override
    public void init(HttpSecurity http) {
        Function<SpiffeId, Collection<? extends GrantedAuthority>> mapping = this.authorities;
        http.x509(x509 -> x509.x509PrincipalExtractor(new SpiffeIdX509PrincipalExtractor())
                .authenticationUserDetailsService(token -> SpiffeWorkloadUsers.user(token.getName(), mapping)));
    }
}
