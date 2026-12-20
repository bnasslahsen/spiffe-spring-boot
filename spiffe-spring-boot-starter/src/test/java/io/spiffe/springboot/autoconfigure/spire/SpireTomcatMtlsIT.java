package io.spiffe.springboot.autoconfigure.spire;

import org.junit.jupiter.api.BeforeAll;

/**
 * mTLS on Tomcat with an SVID from a real SPIRE agent.
 */
class SpireTomcatMtlsIT extends AbstractSpireMtlsIT {

    @BeforeAll
    static void start() {
        startServer("servlet");
    }
}
