package edu.thesis.adaptivemfa;

import com.fasterxml.jackson.databind.JsonNode;
import org.jboss.logging.Logger;
import org.keycloak.authentication.FormAction;
import org.keycloak.authentication.FormContext;
import org.keycloak.authentication.ValidationContext;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;

import java.util.HashMap;
import java.util.Map;

/**
 * Last step of the "Create account" form. Once Keycloak has created the account, the risk engine
 * scores the registration (network, sign-ups from the same IP / browser, recent failures):
 * <ul>
 *   <li>approved - nothing else; the account works at once;</li>
 *   <li>pending  - the account is held by the {@link RegistrationApprovalRequiredAction} until an
 *       administrator approves it on the dashboard;</li>
 *   <li>blocked  - held the same way and shown as refused; the engine also blocklists the account.</li>
 * </ul>
 * If the risk engine is unreachable the account is held as pending (fail safe).
 */
public class RegistrationRiskFormAction implements FormAction {
    private static final Logger LOG = Logger.getLogger(RegistrationRiskFormAction.class);
    /** Mirror of the engine's decision on the user, for administrators looking in Keycloak. */
    public static final String APPROVAL_ATTR = "adaptiveMfaApproval";

    private final RiskClient client;

    public RegistrationRiskFormAction(RiskClient client) {
        this.client = client;
    }

    static Map<String, Object> context(KeycloakSession session, RealmModel realm, UserModel user,
                                       String ip, jakarta.ws.rs.core.HttpHeaders headers) {
        Map<String, Object> body = new HashMap<>();
        String ua = headers.getHeaderString("User-Agent");
        body.put("username", user.getUsername());
        body.put("ip", ip);
        body.put("user_agent", ua == null ? "" : ua);
        body.put("device_id", DeviceCookie.readOrCreate(session, realm, headers));
        if (user.getEmail() != null && !user.getEmail().isBlank()) {
            body.put("email", user.getEmail());
        }
        return body;
    }

    /** Applies the engine's decision to a new account; returns the status. */
    static String apply(UserModel user, JsonNode r) {
        String status = r == null ? "pending" : r.path("status").asText("pending");
        user.setSingleAttribute(APPROVAL_ATTR, status);
        if (!"approved".equals(status)) {
            user.addRequiredAction(RegistrationApprovalRequiredActionFactory.ID);
        }
        return status;
    }

    @Override
    public void success(FormContext context) {
        UserModel user = context.getUser();
        String ip = context.getConnection().getRemoteAddr();
        JsonNode r = client.register(context(context.getSession(), context.getRealm(), user, ip,
                context.getHttpRequest().getHttpHeaders()));
        String status = apply(user, r);
        context.getEvent().detail("registration_status", status);
        LOG.infof("registration risk user=%s ip=%s status=%s score=%s reasons=%s", user.getUsername(), ip, status,
                r == null ? "n/a" : r.path("score").asText(),
                r == null ? "risk engine unavailable (fail-safe pending)" : r.path("reasons").toString());
    }

    @Override
    public void validate(ValidationContext context) {
        context.success();
    }

    @Override
    public void buildPage(FormContext context, LoginFormsProvider form) {
    }

    @Override
    public boolean requiresUser() {
        return false;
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
