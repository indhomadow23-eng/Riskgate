package edu.thesis.adaptivemfa;

import org.keycloak.Config;
import org.keycloak.authentication.FormAction;
import org.keycloak.authentication.FormActionFactory;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderConfigProperty;

import java.util.List;

public class RegistrationRiskFormActionFactory implements FormActionFactory {
    public static final String ID = "adaptive-mfa-registration-risk";
    private static final RiskClient CLIENT = new RiskClient();
    private static final AuthenticationExecutionModel.Requirement[] CHOICES = {
            AuthenticationExecutionModel.Requirement.REQUIRED,
            AuthenticationExecutionModel.Requirement.DISABLED};

    @Override public String getId() { return ID; }
    @Override public String getDisplayType() { return "Adaptive MFA - Registration Risk"; }
    @Override public String getReferenceCategory() { return "risk"; }
    @Override public boolean isConfigurable() { return false; }
    @Override public AuthenticationExecutionModel.Requirement[] getRequirementChoices() { return CHOICES; }
    @Override public boolean isUserSetupAllowed() { return false; }
    @Override public String getHelpText() {
        return "Scores a new self-registered account with the risk engine: approved at once, or held for "
                + "administrator approval (risky) or refused (clear attack).";
    }
    @Override public List<ProviderConfigProperty> getConfigProperties() { return List.of(); }
    @Override public FormAction create(KeycloakSession session) { return new RegistrationRiskFormAction(CLIENT); }
    @Override public void init(Config.Scope config) { }
    @Override public void postInit(KeycloakSessionFactory factory) { }
    @Override public void close() { }
}
