package io.spiffe.springboot.autoconfigure.ssl;

import io.spiffe.springboot.ssl.SpiffeSslBundleRegistrar;
import org.springframework.boot.actuate.autoconfigure.web.ManagementContextConfiguration;
import org.springframework.boot.actuate.autoconfigure.web.ManagementContextType;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.context.annotation.Import;

/**
 * Gives an Actuator server on its own port ({@code management.server.port}) the same SSL context as the main server.
 * <p>
 * Spring Boot runs that server in a child context, which does not apply the main context's server customizers: with
 * {@code management.server.ssl.bundle=spiffe} it was configured from the bundle's stores alone, so it accepted any SVID
 * from a trusted trust domain, whatever {@code spiffe.ssl.allowed-ids} says.
 */
@ManagementContextConfiguration(value = ManagementContextType.CHILD, proxyBeanMethods = false)
@ConditionalOnBean(SpiffeSslBundleRegistrar.class)
@Import({ SpiffeSslAutoConfiguration.TomcatSslConfiguration.class,
        SpiffeSslAutoConfiguration.NettySslConfiguration.class,
        SpiffeSslAutoConfiguration.JettySslConfiguration.class })
class SpiffeManagementSslConfiguration {

}
