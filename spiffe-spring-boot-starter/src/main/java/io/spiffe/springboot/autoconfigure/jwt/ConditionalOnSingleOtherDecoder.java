package io.spiffe.springboot.autoconfigure.jwt;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

import org.springframework.context.annotation.Conditional;

/**
 * Matches when the application has exactly one decoder bean of the given type that is not a SPIFFE decoder.
 *
 * @author bnasslahsen
 */
@Target({ ElementType.TYPE, ElementType.METHOD })
@Retention(RetentionPolicy.RUNTIME)
@Conditional(OnSingleOtherDecoderCondition.class)
@interface ConditionalOnSingleOtherDecoder {

    /**
     * The decoder interface to look for.
     *
     * @return {@code JwtDecoder} or {@code ReactiveJwtDecoder}
     */
    Class<?> type();
}
