package edu.thesis.adaptivemfa;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.jboss.logging.Logger;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Map;

/** Minimal HTTP client for the Python risk-engine service. */
public final class RiskClient {
    private static final Logger LOG = Logger.getLogger(RiskClient.class);
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final HttpClient HTTP = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(2)).build();

    private final String baseUrl;
    private final String apiKey;

    public RiskClient() {
        this(env("RISK_ENGINE_URL", "http://risk-engine:8090"), System.getenv("RISK_API_KEY"));
    }

    public RiskClient(String baseUrl, String apiKey) {
        this.baseUrl = baseUrl.endsWith("/") ? baseUrl.substring(0, baseUrl.length() - 1) : baseUrl;
        this.apiKey = apiKey;
    }

    private static String env(String k, String def) {
        String v = System.getenv(k);
        return v == null || v.isBlank() ? def : v;
    }

    /** Returns the assessment JSON, or null if the service is unreachable or errors. */
    public JsonNode assess(Map<String, Object> body) {
        return post("/assess", body);
    }

    public void event(Map<String, Object> body) {
        post("/event", body);
    }

    /** Scores a new self-registered account: {status: approved|pending|blocked, ...}, or null. */
    public JsonNode register(Map<String, Object> body) {
        return post("/register", body);
    }

    /** {status: approved|pending|blocked|unknown} of a self-registered account, or null. */
    public JsonNode registrationStatus(String username) {
        return post("/registration-status", Map.of("username", username));
    }

    private JsonNode post(String path, Map<String, Object> body) {
        try {
            HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(baseUrl + path))
                    .timeout(Duration.ofSeconds(3))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(JSON.writeValueAsString(body)));
            if (apiKey != null && !apiKey.isBlank()) {
                b.header("X-Api-Key", apiKey);
            }
            HttpResponse<String> r = HTTP.send(b.build(), HttpResponse.BodyHandlers.ofString());
            if (r.statusCode() != 200) {
                LOG.warnf("risk engine %s returned HTTP %d: %s", path, r.statusCode(), r.body());
                return null;
            }
            return JSON.readTree(r.body());
        } catch (Exception e) {
            LOG.warnf("risk engine %s unreachable: %s", path, e.toString());
            return null;
        }
    }
}
