package io.spiffe.springboot.autoconfigure.security;

import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBooleanProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;
import org.springframework.security.web.authentication.preauth.x509.X509PrincipalExtractor;

/**
 * Contributes the SPIFFE X.509 principal extractor when Spring Security is present.
 * <p>
 * Active when Spring Security's web {@link X509PrincipalExtractor} is on the classpath and {@code spiffe.enabled} is
 * not {@code false}. The extractor is only registered as a bean; it is up to the application to plug it into its
 * security filter chain.
 *
 * @author bnasslahsen
 */
@AutoConfiguration
@ConditionalOnClass(X509PrincipalExtractor.class)
@ConditionalOnBooleanProperty(name = "spiffe.enabled", matchIfMissing = true)
public class SpiffeSecurityAutoConfiguration {

    /**
     * Creates the {@link SpiffeIdX509PrincipalExtractor} bean.
     * <p>
     * Backs off when the application already defines a bean of type {@link SpiffeIdX509PrincipalExtractor}.
     *
     * @return the X.509 principal extractor that uses the peer's SPIFFE ID as the principal name
     */
    @Bean
    @ConditionalOnMissingBean
    public SpiffeIdX509PrincipalExtractor spiffeIdX509PrincipalExtractor() {
        return new SpiffeIdX509PrincipalExtractor();
    }
}
