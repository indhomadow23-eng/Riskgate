package edu.thesis.adaptivemfa;

import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.authenticators.conditional.ConditionalAuthenticator;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;

/** Condition that is true when the risk assessment classified the login at a given level. */
public class RiskLevelCondition implements ConditionalAuthenticator {
    /** MEDIUM -> one-time code. A missing note (assessment not run) also steps up, failing safe. */
    public static final RiskLevelCondition MEDIUM = new RiskLevelCondition("MEDIUM", true);
    /** HIGH -> strong MFA (CRITICAL logins are denied before this runs). */
    public static final RiskLevelCondition HIGH = new RiskLevelCondition("HIGH", false);

    private final String level;
    private final boolean matchWhenMissing;

    private RiskLevelCondition(String level, boolean matchWhenMissing) {
        this.level = level;
        this.matchWhenMissing = matchWhenMissing;
    }

    @Override
    public boolean matchCondition(AuthenticationFlowContext context) {
        String note = context.getAuthenticationSession().getAuthNote(RiskAssessmentAuthenticator.NOTE_LEVEL);
        return note == null ? matchWhenMissing : level.equals(note);
    }

    @Override public void action(AuthenticationFlowContext context) { }
    @Override public boolean requiresUser() { return true; }
    @Override public void setRequiredActions(KeycloakSession session, RealmModel realm, UserModel user) { }
    @Override public void close() { }
}
