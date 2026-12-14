package io.spiffe.springboot.autoconfigure;

import io.spiffe.springboot.web.SpiffeAuthorizationPolicy;
import org.springframework.beans.factory.ListableBeanFactory;
import org.springframework.boot.autoconfigure.condition.ConditionOutcome;
import org.springframework.boot.autoconfigure.condition.SpringBootCondition;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.context.annotation.ConditionContext;
import org.springframework.core.env.Environment;
import org.springframework.core.type.AnnotatedTypeMetadata;

import java.util.ArrayList;
import java.util.List;

/**
 * Matches when a setting that restricts callers is configured, or the application defines a
 * {@link SpiffeAuthorizationPolicy}, and {@code spiffe.workload-api.required} is not {@code false}.
 *
 * @author bnasslahsen
 */
class OnRestrictionsWithoutIdentityCondition extends SpringBootCondition {

    @Override
    public ConditionOutcome getMatchOutcome(ConditionContext context, AnnotatedTypeMetadata metadata) {
        Environment environment = context.getEnvironment();
        if (Boolean.FALSE.equals(environment.getProperty("spiffe.workload-api.required", Boolean.class))) {
            return ConditionOutcome.noMatch("spiffe.workload-api.required=false");
        }
        List<String> restrictions = restrictions(environment, context.getBeanFactory());
        return restrictions.isEmpty() ? ConditionOutcome.noMatch("no SPIFFE setting restricts callers")
                : ConditionOutcome.match("callers are restricted by " + restrictions);
    }

    /** What only takes effect with an identity source: allow-lists, rules, JWT audiences and the application's policy. */
    static List<String> restrictions(Environment environment, ListableBeanFactory beanFactory) {
        SpiffeProperties properties = Binder.get(environment).bind("spiffe", SpiffeProperties.class)
                .orElseGet(SpiffeProperties::new);
        List<String> restrictions = new ArrayList<>();
        if (!properties.getMtls().getServer().getAllowedIds().isEmpty()) {
            restrictions.add("spiffe.mtls.server.allowed-ids");
        }
        if (!properties.getMtls().getServer().getRules().isEmpty()) {
            restrictions.add("spiffe.mtls.server.rules");
        }
        if (!properties.getSsl().getAllowedIds().isEmpty()) {
            restrictions.add("spiffe.ssl.allowed-ids");
        }
        properties.getSsl().getBundles().forEach((name, bundle) -> {
            if (!bundle.getAllowedIds().isEmpty()) {
                restrictions.add("spiffe.ssl.bundles." + name + ".allowed-ids");
            }
        });
        if (!properties.getJwt().getResourceServer().getAudiences().isEmpty()) {
            restrictions.add("spiffe.jwt.resource-server.audiences");
        }
        // Without an identity source the starter defines no policy, so any bean of this type is the application's.
        if (beanFactory != null) {
            for (String name : beanFactory.getBeanNamesForType(SpiffeAuthorizationPolicy.class, true, false)) {
                restrictions.add("the SpiffeAuthorizationPolicy bean '" + name + "'");
            }
        }
        return restrictions;
    }
}
