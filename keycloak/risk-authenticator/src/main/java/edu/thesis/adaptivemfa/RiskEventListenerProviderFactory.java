package edu.thesis.adaptivemfa;

import org.keycloak.Config;
import org.keycloak.events.EventListenerProvider;
import org.keycloak.events.EventListenerProviderFactory;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;

public class RiskEventListenerProviderFactory implements EventListenerProviderFactory {
    public static final String ID = "adaptive-mfa-risk";
    private static final RiskClient CLIENT = new RiskClient();

    @Override public EventListenerProvider create(KeycloakSession session) { return new RiskEventListenerProvider(CLIENT); }
    @Override public void init(Config.Scope config) { }
    @Override public void postInit(KeycloakSessionFactory factory) { }
    @Override public void close() { }
    @Override public String getId() { return ID; }
}
