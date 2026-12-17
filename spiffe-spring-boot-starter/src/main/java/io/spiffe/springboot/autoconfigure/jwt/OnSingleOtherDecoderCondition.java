package io.spiffe.springboot.autoconfigure.jwt;

import io.spiffe.springboot.jwt.SpiffeJwtDecoder;
import org.springframework.beans.factory.config.ConfigurableListableBeanFactory;
import org.springframework.boot.autoconfigure.condition.ConditionOutcome;
import org.springframework.boot.autoconfigure.condition.SpringBootCondition;
import org.springframework.context.annotation.ConditionContext;
import org.springframework.context.annotation.ConfigurationCondition;
import org.springframework.core.type.AnnotatedTypeMetadata;
import org.springframework.util.ClassUtils;

/**
 * Matches when the application has exactly one decoder bean of the kind named by the {@code type} attribute of
 * {@link ConditionalOnSingleOtherDecoder}, and that bean is not already a SPIFFE decoder.
 * <p>
 * With none there is nothing to combine with. With several the application already chooses between decoders itself,
 * and a second {@code @Primary} bean would break its wiring, so the starter stays out.
 *
 * @author bnasslahsen
 */
class OnSingleOtherDecoderCondition extends SpringBootCondition implements ConfigurationCondition {

    @Override
    public ConfigurationPhase getConfigurationPhase() {
        return ConfigurationPhase.REGISTER_BEAN;
    }

    @Override
    public ConditionOutcome getMatchOutcome(ConditionContext context, AnnotatedTypeMetadata metadata) {
        Object typeName = metadata.getAnnotationAttributes(ConditionalOnSingleOtherDecoder.class.getName(), true).get("type");
        ConfigurableListableBeanFactory beanFactory = context.getBeanFactory();
        if (beanFactory == null) {
            return ConditionOutcome.noMatch("no bean factory");
        }
        if (!(typeName instanceof String name)) {
            return ConditionOutcome.noMatch("no decoder type");
        }
        Class<?> type = ClassUtils.resolveClassName(name, context.getClassLoader());
        String[] names = beanFactory.getBeanNamesForType(type, true, false);
        if (names.length != 1) {
            return ConditionOutcome.noMatch(names.length + " " + type.getSimpleName() + " beans");
        }
        Class<?> beanType = beanFactory.getType(names[0], false);
        if (beanType != null && isSpiffeDecoder(beanType)) {
            return ConditionOutcome.noMatch("the only " + type.getSimpleName() + " is already a SPIFFE decoder");
        }
        return ConditionOutcome.match("one other " + type.getSimpleName() + ": " + names[0]);
    }

    // By name, so that the reactive classes are not loaded in a servlet application without Reactor.
    private static boolean isSpiffeDecoder(Class<?> beanType) {
        for (Class<?> current = beanType; current != null; current = current.getSuperclass()) {
            String name = current.getName();
            String here = OnSingleOtherDecoderCondition.class.getPackageName();
            if (name.equals(SpiffeJwtDecoder.class.getName()) || name.equals(here + ".SpiffeReactiveJwtDecoder")
                    || name.startsWith(here + ".SpiffeRouting")) {
                return true;
            }
        }
        return false;
    }
}
