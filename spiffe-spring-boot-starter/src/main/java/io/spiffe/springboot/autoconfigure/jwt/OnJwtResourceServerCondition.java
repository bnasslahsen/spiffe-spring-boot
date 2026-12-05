package io.spiffe.springboot.autoconfigure.jwt;

import org.springframework.boot.autoconfigure.condition.ConditionOutcome;
import org.springframework.boot.autoconfigure.condition.SpringBootCondition;
import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.context.annotation.ConditionContext;
import org.springframework.core.type.AnnotatedTypeMetadata;

import java.util.List;

/**
 * Matches when spiffe.jwt.resource-server.audiences has at least one entry, in either list or comma form.
 *
 * @author bnasslahsen
 */
class OnJwtResourceServerCondition extends SpringBootCondition {

    @Override
    public ConditionOutcome getMatchOutcome(ConditionContext context, AnnotatedTypeMetadata metadata) {
        List<String> audiences = Binder.get(context.getEnvironment())
                .bind("spiffe.jwt.resource-server.audiences", Bindable.listOf(String.class))
                .orElse(List.of());
        return audiences.isEmpty() ? ConditionOutcome.noMatch("no spiffe.jwt.resource-server.audiences")
                : ConditionOutcome.match("spiffe.jwt.resource-server.audiences=" + audiences);
    }
}
