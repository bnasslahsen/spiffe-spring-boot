package io.spiffe.springboot.autoconfigure;

import io.spiffe.springboot.core.workloadapi.WorkloadApiAddress;
import org.springframework.boot.autoconfigure.condition.ConditionOutcome;
import org.springframework.boot.autoconfigure.condition.SpringBootCondition;
import org.springframework.context.annotation.ConditionContext;
import org.springframework.core.type.AnnotatedTypeMetadata;

import java.util.Optional;

/**
 * Matches when a Workload API is required ({@code spiffe.workload-api.required=true}), or when its address is
 * configured, exported in SPIFFE_ENDPOINT_SOCKET, or present at a well-known path.
 *
 * @author bnasslahsen
 */
class OnWorkloadApiSocketCondition extends SpringBootCondition {

    @Override
    public ConditionOutcome getMatchOutcome(ConditionContext context, AnnotatedTypeMetadata metadata) {
        // Decided on the property alone, never on the file system: Spring AOT evaluates conditions at build time.
        if (Boolean.TRUE.equals(context.getEnvironment().getProperty("spiffe.workload-api.required", Boolean.class))) {
            return ConditionOutcome.match("spiffe.workload-api.required=true");
        }
        try {
            Optional<WorkloadApiAddress> address = WorkloadApiAddresses.resolve(context.getEnvironment());
            return address.map(a -> ConditionOutcome.match("SPIFFE Workload API found at " + a))
                    .orElseGet(() -> ConditionOutcome.noMatch("no SPIFFE Workload API socket configured or found"));
        } catch (IllegalArgumentException ex) {
            // A malformed address is still intent: match, so the bean fails loudly instead of silently disabling SPIFFE.
            return ConditionOutcome.match("SPIFFE Workload API address configured: " + ex.getMessage());
        }
    }
}
