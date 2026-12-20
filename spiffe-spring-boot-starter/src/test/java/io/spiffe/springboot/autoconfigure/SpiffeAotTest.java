package io.spiffe.springboot.autoconfigure;

import io.spiffe.springboot.autoconfigure.actuate.SpiffeActuatorAutoConfiguration;
import io.spiffe.springboot.autoconfigure.jwt.SpiffeJwtClientAutoConfiguration;
import io.spiffe.springboot.autoconfigure.jwt.SpiffeJwtCoexistenceAutoConfiguration;
import io.spiffe.springboot.autoconfigure.jwt.SpiffeResourceServerAutoConfiguration;
import io.spiffe.springboot.autoconfigure.observe.SpiffeObservabilityAutoConfiguration;
import io.spiffe.springboot.autoconfigure.security.SpiffeSecurityAutoConfiguration;
import io.spiffe.springboot.autoconfigure.ssl.SpiffeSslAutoConfiguration;
import io.spiffe.springboot.autoconfigure.web.SpiffeWebAutoConfiguration;
import io.spiffe.springboot.core.SpiffeIdentitySource;
import io.spiffe.springboot.core.jwt.SpiffeJwtValidator;
import io.spiffe.springboot.jwt.SpiffeJwtClientHttpRequestInterceptor;
import io.spiffe.springboot.ssl.SpiffeSslBundle;
import io.spiffe.springboot.test.TestIdentitySource;
import io.spiffe.springboot.test.TestPki;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.aot.test.generate.TestGenerationContext;
import org.springframework.boot.autoconfigure.ImportAutoConfiguration;
import org.springframework.boot.autoconfigure.ssl.SslAutoConfiguration;
import org.springframework.boot.ssl.SslBundles;
import org.springframework.context.ApplicationContextInitializer;
import org.springframework.context.annotation.AnnotationConfigUtils;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.aot.ApplicationContextAotGenerator;
import org.springframework.context.support.GenericApplicationContext;
import org.springframework.core.test.tools.CompileWithForkedClassLoader;
import org.springframework.core.test.tools.SourceFile;
import org.springframework.core.test.tools.TestCompiler;
import org.springframework.javapoet.ClassName;
import org.springframework.mock.env.MockEnvironment;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests that the starter's auto-configurations run from the code Spring AOT generates, as in an AOT-processed jar.
 *
 * @author bnasslahsen
 */
@CompileWithForkedClassLoader
class SpiffeAotTest {

    @Test
    @DisplayName("the auto-configurations are processed ahead of time and the generated context starts with the same beans")
    @SuppressWarnings("unchecked")
    void processedAheadOfTime() {
        GenericApplicationContext processed = context();
        TestGenerationContext generation = new TestGenerationContext();
        ClassName initializer = new ApplicationContextAotGenerator().processAheadOfTime(processed, generation);
        generation.writeGeneratedContent();
        TestCompiler.forSystem().with(generation).compile(compiled -> {
            assertThat(compiled.getSourceFiles().stream().map(SourceFile::getClassName))
                    .contains(SpiffeSslAutoConfiguration.class.getName() + "__BeanDefinitions");
            GenericApplicationContext started = new GenericApplicationContext();
            started.setEnvironment(environment());
            compiled.getInstance(ApplicationContextInitializer.class, initializer.toString()).initialize(started);
            started.refresh();
            try {
                assertThat(started.getBean(SpiffeIdentitySource.class).spiffeId())
                        .hasToString("spiffe://example.org/app");
                assertThat(((SpiffeSslBundle) started.getBean(SslBundles.class).getBundle("spiffe")).allowed())
                        .hasToString("one of [spiffe://example.org/orders]");
                assertThat(started.getBeansOfType(SpiffeJwtValidator.class)).hasSize(1);
                assertThat(started.getBeansOfType(SpiffeJwtClientHttpRequestInterceptor.class)).hasSize(1);
            } finally {
                started.close();
            }
        });
    }

    private static GenericApplicationContext context() {
        GenericApplicationContext context = new GenericApplicationContext();
        context.setEnvironment(environment());
        AnnotationConfigUtils.registerAnnotationConfigProcessors(context);
        context.registerBean(Application.class);
        return context;
    }

    private static MockEnvironment environment() {
        return new MockEnvironment().withProperty("spiffe.ssl.allowed-ids", "spiffe://example.org/orders")
                .withProperty("spiffe.jwt.resource-server.audiences", "orders")
                .withProperty("spiffe.jwt.client.audiences.orders.internal", "orders");
    }

    @Configuration(proxyBeanMethods = false)
    @ImportAutoConfiguration({ SpiffeWorkloadApiAutoConfiguration.class, SpiffeIdentityRequiredAutoConfiguration.class,
            SpiffeSslAutoConfiguration.class, SslAutoConfiguration.class, SpiffeWebAutoConfiguration.class,
            SpiffeSecurityAutoConfiguration.class, SpiffeResourceServerAutoConfiguration.class,
            SpiffeJwtCoexistenceAutoConfiguration.class, SpiffeJwtClientAutoConfiguration.class,
            SpiffeActuatorAutoConfiguration.class, SpiffeObservabilityAutoConfiguration.class })
    static class Application {

        // What spiffe.workload-api.required=true and a socket do in production: decide at build time that an identity exists.
        @Bean(destroyMethod = "close")
        TestIdentitySource spiffeIdentitySource() {
            return new TestIdentitySource(TestPki.forTrustDomain("example.org"), "spiffe://example.org/app");
        }
    }
}
