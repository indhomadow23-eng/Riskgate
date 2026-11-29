package edu.thesis.adaptivemfa;

import org.keycloak.Config;
import org.keycloak.authentication.authenticators.conditional.ConditionalAuthenticator;
import org.keycloak.authentication.authenticators.conditional.ConditionalAuthenticatorFactory;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderConfigProperty;

import java.util.List;

/** Condition for the strong-MFA (passkey) sub-flow: true when the login was rated HIGH (CRITICAL logins are denied). */
public class RiskHighConditionFactory implements ConditionalAuthenticatorFactory {
    public static final String ID = "adaptive-mfa-condition-risk-high";
    private static final AuthenticationExecutionModel.Requirement[] CHOICES = {
            AuthenticationExecutionModel.Requirement.REQUIRED,
            AuthenticationExecutionModel.Requirement.DISABLED};

    @Override public String getId() { return ID; }
    @Override public String getDisplayType() { return "Condition - Adaptive MFA risk is HIGH"; }
    @Override public String getReferenceCategory() { return "condition"; }
    @Override public boolean isConfigurable() { return false; }
    @Override public AuthenticationExecutionModel.Requirement[] getRequirementChoices() { return CHOICES; }
    @Override public boolean isUserSetupAllowed() { return false; }
    @Override public String getHelpText() { return "True when the risk assessment requires strong MFA (passkey)."; }
    @Override public List<ProviderConfigProperty> getConfigProperties() { return List.of(); }
    @Override public ConditionalAuthenticator getSingleton() { return RiskLevelCondition.HIGH; }
    @Override public void init(Config.Scope config) { }
    @Override public void postInit(KeycloakSessionFactory factory) { }
    @Override public void close() { }
}
