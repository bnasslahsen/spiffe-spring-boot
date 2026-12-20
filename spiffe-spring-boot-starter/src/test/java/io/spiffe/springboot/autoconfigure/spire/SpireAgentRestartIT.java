package io.spiffe.springboot.autoconfigure.spire;

import io.spiffe.springboot.core.workloadapi.WorkloadApiIdentitySource;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.math.BigInteger;
import java.time.Duration;

import static org.awaitility.Awaitility.await;

/**
 * An identity keeps its last SVID while the SPIRE agent is down and receives SVIDs again once it is back.
 *
 * @author bnasslahsen
 */
@EnabledOnOs(OS.LINUX)
@Testcontainers(disabledWithoutDocker = true)
class SpireAgentRestartIT {

    @Test
    @DisplayName("the identity survives an agent restart: the last SVID stays in use, then the watch reconnects")
    void agentRestart() {
        SpireEnvironment spire = SpireEnvironment.get();
        try (WorkloadApiIdentitySource identity = spire.connect(SpireEnvironment.ROTATING)) {
            spire.stopAgent();
            BigInteger kept = serial(identity);
            try {
                await().during(Duration.ofSeconds(5)).atMost(Duration.ofSeconds(10))
                        .until(() -> serial(identity).equals(kept));
            } finally {
                spire.startAgent();
            }
            await().atMost(Duration.ofSeconds(4L * SpireEnvironment.ROTATING_TTL_SECONDS))
                    .pollInterval(Duration.ofSeconds(1)).until(() -> !serial(identity).equals(kept));
        }
    }

    private static BigInteger serial(WorkloadApiIdentitySource identity) {
        return identity.x509Svid().getLeaf().getSerialNumber();
    }
}
