package edu.thesis.adaptivemfa;

import jakarta.ws.rs.core.Cookie;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.NewCookie;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;

import java.util.UUID;

/** Long-lived random device identifier in a first-party cookie (sign-in, registration and approval steps). */
final class DeviceCookie {
    static final String NAME = "ADAPTIVE_MFA_DEVICE";
    private static final int MAX_AGE = 400 * 24 * 3600;

    private DeviceCookie() {
    }

    static String readOrCreate(KeycloakSession session, RealmModel realm, HttpHeaders headers) {
        Cookie c = headers.getCookies().get(NAME);
        if (c != null && c.getValue() != null && c.getValue().matches("[0-9a-f-]{36}")) {
            return c.getValue();
        }
        String id = UUID.randomUUID().toString();
        NewCookie cookie = new NewCookie.Builder(NAME).value(id).path("/realms/" + realm.getName() + "/")
                .maxAge(MAX_AGE).httpOnly(true)
                .secure("https".equals(session.getContext().getUri().getBaseUri().getScheme()))
                .sameSite(NewCookie.SameSite.LAX).build();
        session.getContext().getHttpResponse().setCookieIfAbsent(cookie);
        return id;
    }
}
