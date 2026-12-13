package io.spiffe.springboot.autoconfigure;

import org.springframework.boot.diagnostics.AbstractFailureAnalyzer;
import org.springframework.boot.diagnostics.FailureAnalysis;

/**
 * Explains a {@link SpiffeIdentityRequiredException}: which settings would go unenforced, and how to fix it.
 *
 * @author bnasslahsen
 */
class SpiffeIdentityRequiredFailureAnalyzer extends AbstractFailureAnalyzer<SpiffeIdentityRequiredException> {

    @Override
    protected FailureAnalysis analyze(Throwable rootFailure, SpiffeIdentityRequiredException cause) {
        return new FailureAnalysis(String.join(", ", cause.restrictions()) + " restrict callers, but no SPIFFE identity"
                + " source exists: no Workload API socket is configured (spiffe.workload-api.socket,"
                + " SPIFFE_ENDPOINT_SOCKET) or found at a known path, so nothing would enforce them.",
                "Mount the agent socket or point the application at it, or set spiffe.workload-api.required=false to"
                + " start without SPIFFE, for example in a developer profile.", cause);
    }
}
