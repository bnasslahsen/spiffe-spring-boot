package io.spiffe.springboot.autoconfigure.diagnostics;

import io.spiffe.springboot.core.exception.SpiffeIdentityException;
import org.springframework.boot.diagnostics.AbstractFailureAnalyzer;
import org.springframework.boot.diagnostics.FailureAnalysis;

/**
 * Explains a startup that failed because no SPIFFE identity could be obtained.
 *
 * @author bnasslahsen
 */
class SpiffeIdentityFailureAnalyzer extends AbstractFailureAnalyzer<SpiffeIdentityException> {

    static final String ACTION = """
            Check that:
              - a SPIRE agent (or another SPIFFE Workload API) is running and its socket is mounted where the \
            application looks for it: 'spiffe.workload-api.socket', or the SPIFFE_ENDPOINT_SOCKET environment variable;
              - this workload is registered, so the agent has an SVID to give it ('spire-server entry show');
              - 'spiffe.workload-api.init-timeout' leaves the agent enough time to answer.
            To start without a SPIFFE identity, set 'spiffe.enabled=false'.""";

    @Override
    protected FailureAnalysis analyze(Throwable rootFailure, SpiffeIdentityException cause) {
        return new FailureAnalysis("The application could not obtain its SPIFFE identity: " + cause.getMessage(), ACTION,
                cause);
    }
}
