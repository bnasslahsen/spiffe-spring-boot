package io.github.springbootspiffe.autoconfigure.security;

import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBooleanProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;
import org.springframework.security.web.authentication.preauth.x509.X509PrincipalExtractor;

/**
 * Contributes the SPIFFE X.509 principal extractor when Spring Security is present.
 *
 * @author bnasslahsen
 */
@AutoConfiguration
@ConditionalOnClass(X509PrincipalExtractor.class)
@ConditionalOnBooleanProperty(name = "spiffe.enabled", matchIfMissing = true)
public class SpiffeSecurityAutoConfiguration {

	@Bean
	@ConditionalOnMissingBean
	public SpiffeIdX509PrincipalExtractor spiffeIdX509PrincipalExtractor() {
		return new SpiffeIdX509PrincipalExtractor();
	}
}
