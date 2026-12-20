package io.spiffe.springboot.autoconfigure.spire;

import io.spiffe.springboot.autoconfigure.it.MtlsTestApplication;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.time.Duration;

import static org.awaitility.Awaitility.await;

/**
 * An identity keeps its last SVID while the SPIRE agent is down and receives SVIDs again once it is back.
 */
@Testcontainers(disabledWithoutDocker = true)
class SpireAgentRestartIT {

    private static SpireApp app;

    @BeforeAll
    static void start() {
        app = SpireEnvironment.get().startApp(SpireEnvironment.ROTATING, "spring.main.web-application-type=servlet",
                MtlsTestApplication.AUTO_CONFIGURATION_EXCLUDES);
    }

    @AfterAll
    static void stop() {
        if (app != null) {
            app.close();
        }
    }

    @Test
    @DisplayName("the identity survives an agent restart: the last SVID stays in use, then the watch reconnects")
    void agentRestart() throws Exception {
        SpireEnvironment spire = SpireEnvironment.get();
        spire.stopAgent();
        String kept = app.management("spire/serial");
        try {
            await().during(Duration.ofSeconds(5)).atMost(Duration.ofSeconds(10))
                    .until(() -> app.management("spire/serial").equals(kept));
        } finally {
            spire.startAgent();
        }
        await().atMost(Duration.ofSeconds(4L * SpireEnvironment.ROTATING_TTL_SECONDS))
                .pollInterval(Duration.ofSeconds(1)).until(() -> !app.management("spire/serial").equals(kept));
    }
}
