package io.spiffe.springboot.autoconfigure;

import org.springframework.boot.autoconfigure.condition.ConditionOutcome;
import org.springframework.boot.autoconfigure.condition.SpringBootCondition;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.context.annotation.ConditionContext;
import org.springframework.core.env.Environment;
import org.springframework.core.type.AnnotatedTypeMetadata;

import java.util.ArrayList;
import java.util.List;

/**
 * Matches when a setting that restricts callers is configured and {@code spiffe.workload-api.required} is not
 * {@code false}.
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
        List<String> restrictions = restrictions(environment);
        return restrictions.isEmpty() ? ConditionOutcome.noMatch("no SPIFFE setting restricts callers")
                : ConditionOutcome.match("callers are restricted by " + restrictions);
    }

    /** The configured settings that only take effect with an identity source: allow-lists and JWT audiences. */
    static List<String> restrictions(Environment environment) {
        SpiffeProperties properties = Binder.get(environment).bind("spiffe", SpiffeProperties.class)
                .orElseGet(SpiffeProperties::new);
        List<String> restrictions = new ArrayList<>();
        if (!properties.getMtls().getServer().getAllowedIds().isEmpty()) {
            restrictions.add("spiffe.mtls.server.allowed-ids");
        }
        if (!properties.getSsl().getAllowedIds().isEmpty()) {
            restrictions.add("spiffe.ssl.allowed-ids");
        }
        properties.getSsl().getBundles().keySet().forEach(name -> restrictions.add("spiffe.ssl.bundles." + name));
        if (!properties.getJwt().getResourceServer().getAudiences().isEmpty()) {
            restrictions.add("spiffe.jwt.resource-server.audiences");
        }
        return restrictions;
    }
}
