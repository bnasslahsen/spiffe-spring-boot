package io.spiffe.springboot.autoconfigure.security;

import java.util.Collection;
import java.util.function.Function;

import io.spiffe.spiffeid.SpiffeId;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.web.server.ServerHttpSecurity;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.web.server.authentication.ReactivePreAuthenticatedAuthenticationManager;
import reactor.core.publisher.Mono;

/**
 * Authenticates mTLS callers by their SPIFFE ID in a WebFlux security chain: the reactive counterpart of
 * {@link SpiffeHttpConfigurer}.
 *
 * <pre>{@code
 * @Bean
 * SecurityWebFilterChain security(ServerHttpSecurity http) {
 *     return http
 *         .x509(SpiffeServerHttpSecurity.spiffeX509())
 *         .authorizeExchange(exchanges -> exchanges.anyExchange().authenticated())
 *         .build();
 * }
 * }</pre>
 *
 * The principal name is the caller's SPIFFE ID and the caller is granted
 * {@value SpiffeHttpConfigurer#DEFAULT_AUTHORITY} unless a mapping is given. No user store is consulted and no
 * {@code ReactiveUserDetailsService} bean is added to the application.
 *
 * @author bnasslahsen
 */
public final class SpiffeServerHttpSecurity {

    private SpiffeServerHttpSecurity() {
    }

    /**
     * Returns the customizer for {@code http.x509(...)}, granting {@value SpiffeHttpConfigurer#DEFAULT_AUTHORITY}.
     *
     * @return the X.509 customizer
     */
    public static Customizer<ServerHttpSecurity.X509Spec> spiffeX509() {
        return spiffeX509(SpiffeWorkloadUsers.fixed(SpiffeHttpConfigurer.DEFAULT_AUTHORITY));
    }

    /**
     * Returns the customizer for {@code http.x509(...)}, deriving each workload's authorities from its SPIFFE ID.
     *
     * @param authorities the mapping, called on each authentication with the caller's SPIFFE ID
     * @return the X.509 customizer
     */
    public static Customizer<ServerHttpSecurity.X509Spec> spiffeX509(
            Function<SpiffeId, Collection<? extends GrantedAuthority>> authorities) {
        return x509 -> x509.principalExtractor(new SpiffeIdX509PrincipalExtractor())
                .authenticationManager(new ReactivePreAuthenticatedAuthenticationManager(
                        spiffeId -> Mono.fromSupplier(() -> SpiffeWorkloadUsers.user(spiffeId, authorities))));
    }
}
