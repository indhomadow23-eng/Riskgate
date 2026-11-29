package edu.thesis.adaptivemfa;

import org.keycloak.events.Event;
import org.keycloak.events.EventListenerProvider;
import org.keycloak.events.EventType;
import org.keycloak.events.admin.AdminEvent;

import java.util.HashMap;
import java.util.Map;

/**
 * Reports the final outcome of each login (LOGIN / LOGIN_ERROR) to the risk
 * engine so that it can update the user's history (known devices, places,
 * usual hours, recent failures). Enable it only in the adaptive realm.
 */
public class RiskEventListenerProvider implements EventListenerProvider {
    private final RiskClient client;

    public RiskEventListenerProvider(RiskClient client) {
        this.client = client;
    }

    @Override
    public void onEvent(Event event) {
        if (event.getType() != EventType.LOGIN && event.getType() != EventType.LOGIN_ERROR) {
            return;
        }
        String username = event.getDetails() == null ? null : event.getDetails().get("username");
        if (username == null || username.isBlank()) {
            return;
        }
        // A denial by the risk step is already recorded by the engine at /assess.
        if (event.getDetails() != null && "deny".equals(event.getDetails().get("risk_action"))) {
            return;
        }
        Map<String, Object> body = new HashMap<>();
        body.put("username", username);
        body.put("ip", event.getIpAddress());
        body.put("type", event.getType().name());
        body.put("error", event.getError());
        client.event(body);
    }

    @Override
    public void onEvent(AdminEvent event, boolean includeRepresentation) {
    }

    @Override
    public void close() {
    }
}
