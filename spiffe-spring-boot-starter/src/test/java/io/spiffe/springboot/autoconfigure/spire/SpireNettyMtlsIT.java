package io.spiffe.springboot.autoconfigure.spire;

import org.junit.jupiter.api.BeforeAll;

/**
 * mTLS on Reactor Netty with an SVID from a real SPIRE agent.
 */
class SpireNettyMtlsIT extends AbstractSpireMtlsIT {

    @BeforeAll
    static void start() {
        startServer("reactive");
    }
}
