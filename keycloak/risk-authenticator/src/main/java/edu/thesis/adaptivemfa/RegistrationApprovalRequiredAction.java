package edu.thesis.adaptivemfa;

import com.fasterxml.jackson.databind.JsonNode;
import jakarta.ws.rs.core.Response;
import org.jboss.logging.Logger;
import org.keycloak.authentication.RequiredActionContext;
import org.keycloak.authentication.RequiredActionProvider;
import org.keycloak.models.UserModel;

/**
 * Holds a self-registered account that the risk engine did not approve at once. Runs right after
 * "Create account" and at every later sign-in, and asks the engine for the account's status:
 * approved -> the account continues (this step is removed); pending -> "waiting for approval" page;
 * blocked -> "registration refused" page. The risk engine is the single source of truth, so the
 * dashboard decides without needing Keycloak administrator access.
 */
public class RegistrationApprovalRequiredAction implements RequiredActionProvider {
    private static final Logger LOG = Logger.getLogger(RegistrationApprovalRequiredAction.class);
    private final RiskClient client;

    public RegistrationApprovalRequiredAction(RiskClient client) {
        this.client = client;
    }

    @Override
    public void evaluateTriggers(RequiredActionContext context) {
        String s = context.getUser().getFirstAttribute(RegistrationRiskFormAction.APPROVAL_ATTR);
        if ("pending".equals(s) || "blocked".equals(s)) {
            context.getUser().addRequiredAction(RegistrationApprovalRequiredActionFactory.ID);
        }
    }

    @Override
    public void requiredActionChallenge(RequiredActionContext context) {
        check(context);
    }

    @Override
    public void processAction(RequiredActionContext context) {
        check(context);
    }

    private void check(RequiredActionContext context) {
        UserModel user = context.getUser();
        JsonNode r = client.registrationStatus(user.getUsername());
        String status = r == null ? "pending" : r.path("status").asText("pending");
        if ("unknown".equals(status)) {
            // The engine has no record (e.g. its database was reset): score the account again now.
            r = client.register(RegistrationRiskFormAction.context(context.getSession(), context.getRealm(), user,
                    context.getConnection().getRemoteAddr(), context.getHttpRequest().getHttpHeaders()));
            status = r == null ? "pending" : r.path("status").asText("pending");
        }
        user.setSingleAttribute(RegistrationRiskFormAction.APPROVAL_ATTR, status);
        LOG.infof("registration approval user=%s status=%s", user.getUsername(), status);
        if ("approved".equals(status)) {
            context.success();
            return;
        }
        Response page;
        if ("blocked".equals(status)) {
            page = context.form().setError("Your registration was refused. If you think this is a mistake, "
                    + "please contact the IT help desk.").createErrorPage(Response.Status.FORBIDDEN);
        } else {
            page = context.form().setInfo("Your account has been created and is waiting for approval by the "
                    + "IT security team. This usually happens during office hours. Once it is approved, use the "
                    + "link below or simply sign in again.").createInfoPage();
        }
        context.challenge(page);
    }

    @Override
    public void close() {
    }
}
