package edu.thesis.adaptivemfa;

import com.fasterxml.jackson.databind.JsonNode;
import jakarta.ws.rs.core.Response;
import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.Authenticator;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.credential.OTPCredentialModel;
import org.keycloak.models.credential.WebAuthnCredentialModel;

import java.util.HashMap;
import java.util.Map;

/**
 * Runs after the username/password form. Sends the login context to the risk
 * engine (score 0-100) and stores the risk level in the authentication session
 * note {@value #NOTE_LEVEL}:
 * <ul>
 *   <li>LOW    (0-29)   - success; both conditional sub-flows are skipped (password only);</li>
 *   <li>MEDIUM (30-59)  - success; the "risk is MEDIUM" condition runs the OTP sub-flow;</li>
 *   <li>HIGH   (60-84)  - action "strong_mfa": success; the "risk is HIGH" condition runs the
 *       strong-MFA sub-flow: a one-time code (default) or a passkey, chosen by the realm
 *       attribute {@value #STRONG_FACTOR_ATTR} ("otp" or "passkey"). A user who has not set up
 *       that factor is denied, so an attacker cannot enrol their own during a risky login.</li>
 *   <li>CRITICAL (85-100, or HIGH with a clear sign of attack, or blocklisted) - action
 *       "deny": the login is denied.</li>
 * </ul>
 * If the risk engine is unreachable the authenticator fails safe to MEDIUM,
 * i.e. it behaves like static MFA rather than letting the login through.
 */
public class RiskAssessmentAuthenticator implements Authenticator {
    private static final Logger LOG = Logger.getLogger(RiskAssessmentAuthenticator.class);
    public static final String NOTE_LEVEL = "adaptive-mfa.risk-level";
    public static final String NOTE_SCORE = "adaptive-mfa.risk-score";
    public static final String DEVICE_COOKIE = DeviceCookie.NAME;

    private final RiskClient client;

    public RiskAssessmentAuthenticator(RiskClient client) {
        this.client = client;
    }

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        UserModel user = context.getUser();
        String ip = context.getConnection().getRemoteAddr();
        String ua = context.getHttpRequest().getHttpHeaders().getHeaderString("User-Agent");
        String deviceId = readOrCreateDeviceId(context);

        Map<String, Object> body = new HashMap<>();
        body.put("username", user.getUsername());
        body.put("ip", ip);
        body.put("user_agent", ua == null ? "" : ua);
        body.put("device_id", deviceId);
        if (user.getEmail() != null && !user.getEmail().isBlank()) {
            // Where the risk engine sends the "Was this you?" alert after a sign-in from a new device.
            body.put("email", user.getEmail());
        }

        JsonNode r = client.assess(body);
        String level = r == null ? "MEDIUM" : r.path("level").asText("MEDIUM");
        String action = r == null ? "step_up" : r.path("action").asText("step_up");
        String score = r == null ? "n/a" : r.path("score").asText();
        context.getAuthenticationSession().setAuthNote(NOTE_LEVEL, level);
        context.getAuthenticationSession().setAuthNote(NOTE_SCORE, score);
        LOG.infof("risk assessment user=%s ip=%s level=%s action=%s score=%s reasons=%s", user.getUsername(), ip,
                level, action, score, r == null ? "risk engine unavailable (fail-safe MEDIUM)" : r.path("reasons").toString());

        if ("deny".equals(action)) {
            deny(context, level, score, "Sign-in blocked: this login looks unusual. Please contact the IT help desk.");
            return;
        }
        if ("HIGH".equals(level) && !hasStrongFactor(context, user)) {
            deny(context, level, score, "This sign-in needs a second factor that is not set up on this account yet. "
                    + "Please contact the IT help desk.");
            return;
        }
        context.success();
    }

    public static final String STRONG_FACTOR_ATTR = "adaptiveMfaStrongFactor";

    /** True if the user already has the realm's strong factor (OTP by default, or a passkey). */
    private static boolean hasStrongFactor(AuthenticationFlowContext context, UserModel user) {
        String factor = context.getRealm().getAttribute(STRONG_FACTOR_ATTR);
        String type = "passkey".equals(factor) ? WebAuthnCredentialModel.TYPE_TWOFACTOR : OTPCredentialModel.TYPE;
        return user.credentialManager().getStoredCredentialsByTypeStream(type).findAny().isPresent();
    }

    private static void deny(AuthenticationFlowContext context, String level, String score, String message) {
        // risk_action=deny tells the event listener that the engine already recorded the outcome.
        context.getEvent().detail("risk_level", level).detail("risk_score", score).detail("risk_action", "deny");
        Response page = context.form().setError(message).createErrorPage(Response.Status.FORBIDDEN);
        context.failure(AuthenticationFlowError.ACCESS_DENIED, page);
    }

    /** Long-lived random device identifier stored in a first-party cookie. */
    private String readOrCreateDeviceId(AuthenticationFlowContext context) {
        return DeviceCookie.readOrCreate(context.getSession(), context.getRealm(),
                context.getHttpRequest().getHttpHeaders());
    }

    @Override
    public void action(AuthenticationFlowContext context) {
        // No form of its own.
    }

    @Override
    public boolean requiresUser() {
        return true;
    }

    @Override
    public boolean configuredFor(KeycloakSession session, RealmModel realm, UserModel user) {
        return true;
    }

    @Override
    public void setRequiredActions(KeycloakSession session, RealmModel realm, UserModel user) {
    }

    @Override
    public void close() {
    }
}
