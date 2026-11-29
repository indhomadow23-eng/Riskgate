package edu.thesis.adaptivemfa;

import org.keycloak.Config;
import org.keycloak.authentication.RequiredActionFactory;
import org.keycloak.authentication.RequiredActionProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;

public class RegistrationApprovalRequiredActionFactory implements RequiredActionFactory {
    public static final String ID = "adaptive-mfa-registration-approval";
    private static final RiskClient CLIENT = new RiskClient();

    @Override public String getId() { return ID; }
    @Override public String getDisplayText() { return "Adaptive MFA - Wait for registration approval"; }
    @Override public RequiredActionProvider create(KeycloakSession session) { return new RegistrationApprovalRequiredAction(CLIENT); }
    @Override public void init(Config.Scope config) { }
    @Override public void postInit(KeycloakSessionFactory factory) { }
    @Override public void close() { }
}
