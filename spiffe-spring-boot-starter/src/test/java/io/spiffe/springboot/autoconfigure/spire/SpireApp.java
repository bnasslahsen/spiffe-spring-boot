package io.spiffe.springboot.autoconfigure.spire;

import org.testcontainers.containers.GenericContainer;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;

/**
 * The test application running in its container next to the SPIRE agent, reached through its mapped ports.
 */
final class SpireApp implements AutoCloseable {

    // The application's own port, with or without TLS as the test configures it.
    static final int PORT = 8443;

    // Plain HTTP, where the actuator and the test-only spire endpoint report the application's SPIFFE state.
    static final int MANAGEMENT_PORT = 8081;

    private final GenericContainer<?> container;

    SpireApp(GenericContainer<?> container) {
        this.container = container;
    }

    String url(String scheme, String path) {
        return scheme + "://" + this.container.getHost() + ":" + this.container.getMappedPort(PORT) + path;
    }

    /** The body of a management endpoint, such as {@code spire/id}; fails unless the status is 200. */
    String management(String path) throws Exception {
        HttpResponse<String> response = get(path);
        if (response.statusCode() != 200) {
            throw new IllegalStateException("GET /actuator/" + path + " returned " + response.statusCode() + ": "
                    + response.body());
        }
        return response.body();
    }

    HttpResponse<String> get(String path) throws Exception {
        URI uri = URI.create("http://" + this.container.getHost() + ":"
                + this.container.getMappedPort(MANAGEMENT_PORT) + "/actuator/" + path);
        HttpClient client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
        return client.send(HttpRequest.newBuilder(uri).timeout(Duration.ofSeconds(10)).GET().build(),
                HttpResponse.BodyHandlers.ofString());
    }

    @Override
    public void close() {
        this.container.stop();
    }
}
