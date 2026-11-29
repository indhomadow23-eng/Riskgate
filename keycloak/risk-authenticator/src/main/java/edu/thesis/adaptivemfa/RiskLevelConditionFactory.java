package edu.thesis.adaptivemfa;

import org.keycloak.Config;
import org.keycloak.authentication.authenticators.conditional.ConditionalAuthenticator;
import org.keycloak.authentication.authenticators.conditional.ConditionalAuthenticatorFactory;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderConfigProperty;

import java.util.List;

public class RiskLevelConditionFactory implements ConditionalAuthenticatorFactory {
    public static final String ID = "adaptive-mfa-condition-risk-medium";
    private static final AuthenticationExecutionModel.Requirement[] CHOICES = {
            AuthenticationExecutionModel.Requirement.REQUIRED,
            AuthenticationExecutionModel.Requirement.DISABLED};

    @Override public String getId() { return ID; }
    @Override public String getDisplayType() { return "Condition - Adaptive MFA risk is MEDIUM"; }
    @Override public String getReferenceCategory() { return "condition"; }
    @Override public boolean isConfigurable() { return false; }
    @Override public AuthenticationExecutionModel.Requirement[] getRequirementChoices() { return CHOICES; }
    @Override public boolean isUserSetupAllowed() { return false; }
    @Override public String getHelpText() { return "True when the risk assessment requested a step-up."; }
    @Override public List<ProviderConfigProperty> getConfigProperties() { return List.of(); }
    @Override public ConditionalAuthenticator getSingleton() { return RiskLevelCondition.MEDIUM; }
    @Override public void init(Config.Scope config) { }
    @Override public void postInit(KeycloakSessionFactory factory) { }
    @Override public void close() { }
}
