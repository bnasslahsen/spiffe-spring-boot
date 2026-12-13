package io.spiffe.springboot.autoconfigure.security;

import java.util.Collection;
import java.util.function.Function;

import io.spiffe.spiffeid.SpiffeId;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;

/**
 * Builds the {@link UserDetails} of an authenticated workload: its SPIFFE ID as the user name, no password, and the
 * authorities a mapping function gives it.
 *
 * @author bnasslahsen
 */
final class SpiffeWorkloadUsers {

    private SpiffeWorkloadUsers() {
    }

    static Function<SpiffeId, Collection<? extends GrantedAuthority>> fixed(String... authorities) {
        Collection<GrantedAuthority> granted = AuthorityUtils.createAuthorityList(authorities);
        return id -> granted;
    }

    static UserDetails user(String spiffeId, Function<SpiffeId, Collection<? extends GrantedAuthority>> authorities) {
        return new User(spiffeId, "", authorities.apply(SpiffeId.parse(spiffeId)));
    }
}
