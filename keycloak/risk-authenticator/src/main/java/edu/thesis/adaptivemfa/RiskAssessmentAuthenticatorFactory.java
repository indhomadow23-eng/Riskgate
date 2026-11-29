package edu.thesis.adaptivemfa;

import org.keycloak.Config;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.AuthenticatorFactory;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderConfigProperty;

import java.util.List;

public class RiskAssessmentAuthenticatorFactory implements AuthenticatorFactory {
    public static final String ID = "adaptive-mfa-risk-assessment";
    private static final RiskClient CLIENT = new RiskClient();
    private static final AuthenticationExecutionModel.Requirement[] CHOICES = {
            AuthenticationExecutionModel.Requirement.REQUIRED,
            AuthenticationExecutionModel.Requirement.DISABLED};

    @Override public String getId() { return ID; }
    @Override public String getDisplayType() { return "Adaptive MFA - Risk Assessment"; }
    @Override public String getReferenceCategory() { return "risk"; }
    @Override public boolean isConfigurable() { return false; }
    @Override public AuthenticationExecutionModel.Requirement[] getRequirementChoices() { return CHOICES; }
    @Override public boolean isUserSetupAllowed() { return false; }
    @Override public String getHelpText() {
        return "Scores the login with the external risk engine; denies CRITICAL risk and records the level for the step-up condition.";
    }
    @Override public List<ProviderConfigProperty> getConfigProperties() { return List.of(); }
    @Override public Authenticator create(KeycloakSession session) { return new RiskAssessmentAuthenticator(CLIENT); }
    @Override public void init(Config.Scope config) { }
    @Override public void postInit(KeycloakSessionFactory factory) { }
    @Override public void close() { }
}
