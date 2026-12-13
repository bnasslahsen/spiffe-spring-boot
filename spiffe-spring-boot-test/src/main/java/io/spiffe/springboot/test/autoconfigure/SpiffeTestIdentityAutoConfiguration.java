package io.spiffe.springboot.test.autoconfigure;

import io.spiffe.exception.InvalidSpiffeIdException;
import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.springboot.core.SpiffeIdentitySource;
import io.spiffe.springboot.test.TestIdentitySource;
import io.spiffe.springboot.test.TestPki;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBooleanProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.core.env.Environment;

/**
 * Gives an application a self-signed SPIFFE identity, so its tests and local runs need no SPIRE agent.
 * <p>
 * Active when {@code spiffe.test.identity} holds a SPIFFE ID and {@code spiffe.enabled} is not {@code false}:
 *
 * <pre>{@code
 * @SpringBootTest(properties = "spiffe.test.identity=spiffe://example.org/orders")
 * }</pre>
 *
 * It registers a {@link TestPki} for the ID's trust domain and a {@link TestIdentitySource} holding an SVID issued by
 * it. That source is the application's {@link SpiffeIdentitySource}: the starter's own, which needs a Workload API
 * socket, backs off, and everything built on the identity source works as in production (the {@code spiffe} SSL
 * bundle, the peer filter, JWT-SVIDs, health). A test injects the {@link TestPki} to issue certificates for the
 * callers it simulates, and the {@link TestIdentitySource} to rotate the SVID or mint JWT-SVIDs.
 * <p>
 * The identity is trusted by nobody but this application. The class ships only in {@code spiffe-spring-boot-test},
 * which belongs in the {@code test} scope, so a production artifact cannot switch it on by property.
 *
 * @author bnasslahsen
 */
@AutoConfiguration(beforeName = "io.spiffe.springboot.autoconfigure.SpiffeWorkloadApiAutoConfiguration")
@ConditionalOnProperty("spiffe.test.identity")
@ConditionalOnBooleanProperty(name = "spiffe.enabled", matchIfMissing = true)
public class SpiffeTestIdentityAutoConfiguration {

    /** The property holding the SPIFFE ID of the test identity. */
    public static final String IDENTITY_PROPERTY = "spiffe.test.identity";

    private static final Log log = LogFactory.getLog(SpiffeTestIdentityAutoConfiguration.class);

    @Bean
    @ConditionalOnMissingBean
    TestPki spiffeTestPki(Environment environment) {
        return TestPki.forTrustDomain(identity(environment).getTrustDomain().getName());
    }

    @Bean(destroyMethod = "close")
    @ConditionalOnMissingBean(SpiffeIdentitySource.class)
    TestIdentitySource spiffeIdentitySource(TestPki pki, Environment environment) {
        SpiffeId identity = identity(environment);
        log.warn("Using the self-signed SPIFFE test identity " + identity + " (" + IDENTITY_PROPERTY
                + " is set). No SPIRE agent is contacted and no other workload trusts this identity.");
        return new TestIdentitySource(pki, identity.toString());
    }

    private static SpiffeId identity(Environment environment) {
        String value = environment.getProperty(IDENTITY_PROPERTY);
        try {
            return SpiffeId.parse(value);
        } catch (InvalidSpiffeIdException | IllegalArgumentException ex) {
            throw new IllegalStateException("'" + IDENTITY_PROPERTY + "' must be a SPIFFE ID such as "
                    + "spiffe://example.org/my-app, but is '" + value + "': " + ex.getMessage(), ex);
        }
    }
}
