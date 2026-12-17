package io.spiffe.springboot.autoconfigure.jwt;

import java.util.List;

import org.springframework.boot.autoconfigure.condition.ConditionOutcome;
import org.springframework.boot.autoconfigure.condition.SpringBootCondition;
import org.springframework.context.annotation.ConditionContext;
import org.springframework.core.type.AnnotatedTypeMetadata;
import org.springframework.util.StringUtils;

/**
 * Matches when Spring Boot is configured to build a JWT decoder for an identity provider, through one of the
 * {@code spring.security.oauth2.resourceserver.jwt} properties from which it does so.
 * <p>
 * The starter then leaves the plain {@code JwtDecoder} bean to Spring Boot and adds a routing decoder on top of it,
 * where it would otherwise register its own decoder first and make Spring Boot's back off.
 *
 * @author bnasslahsen
 */
class OnIdentityProviderJwtDecoderCondition extends SpringBootCondition {

    private static final String PREFIX = "spring.security.oauth2.resourceserver.jwt.";

    private static final List<String> PROPERTIES = List.of("jwk-set-uri", "issuer-uri", "public-key-location");

    @Override
    public ConditionOutcome getMatchOutcome(ConditionContext context, AnnotatedTypeMetadata metadata) {
        for (String property : PROPERTIES) {
            if (StringUtils.hasText(context.getEnvironment().getProperty(PREFIX + property))) {
                return ConditionOutcome.match(PREFIX + property + " is set");
            }
        }
        return ConditionOutcome.noMatch("no " + PREFIX + "{jwk-set-uri,issuer-uri,public-key-location}");
    }

    /**
     * Matches when the starter should register its plain decoder ahead of Spring Boot: Spring Boot will not build one
     * of its own, or {@code spiffe.jwt.resource-server.coexist=false} asks for the SPIFFE decoder alone.
     */
    static class None extends SpringBootCondition {

        private final OnIdentityProviderJwtDecoderCondition delegate = new OnIdentityProviderJwtDecoderCondition();

        @Override
        public ConditionOutcome getMatchOutcome(ConditionContext context, AnnotatedTypeMetadata metadata) {
            if (Boolean.FALSE.equals(context.getEnvironment().getProperty("spiffe.jwt.resource-server.coexist", Boolean.class))) {
                return ConditionOutcome.match("spiffe.jwt.resource-server.coexist=false");
            }
            ConditionOutcome outcome = this.delegate.getMatchOutcome(context, metadata);
            return new ConditionOutcome(!outcome.isMatch(), outcome.getConditionMessage());
        }
    }
}
