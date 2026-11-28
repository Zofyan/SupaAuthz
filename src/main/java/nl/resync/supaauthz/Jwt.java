package nl.resync.supaauthz;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;

/**
 * Minimal, dependency-free JWT reader. It does NOT verify signatures: we only
 * need the public claims to identify which session a request belongs to and
 * who that session is. Keying identities by `sub` is what makes refresh
 * handling trivial: the access_token rotates, the sub does not.
 *
 * Only top-level claims are read for sub / email / role / exp. This matters:
 * Supabase puts app_metadata before the top-level "role" claim, so a naive
 * search would read app_metadata.role ("admin") as the Postgres role.
 */
public final class Jwt {

    public final String sub;            // null for project keys (anon / service_role)
    public final String email;
    public final String phone;
    public final String role;           // Postgres role: anon / authenticated / service_role
    public final long   expEpochSeconds;

    /** Display name from user_metadata (full_name, name, ...), if any. */
    public final String name;
    /** Application role (see resolveAppRole), or null if none found. */
    public final String appRole;
    /** Where appRole came from: "app_metadata", "user_role claim" or "user_metadata". */
    public final String appRoleSource;
    /** Decoded payload JSON, for claims looked up later (e.g. the org claim path). */
    public final String payload;
    /** True for a signInAnonymously() session (is_anonymous claim). */
    public final boolean anonymousUser;

    private Jwt(String sub, String email, String phone, String role, long exp,
                String name, String appRole, String appRoleSource, String payload) {
        this.sub = sub;
        this.email = email;
        this.phone = phone;
        this.role = role;
        this.expEpochSeconds = exp;
        this.name = name;
        this.appRole = appRole;
        this.appRoleSource = appRoleSource;
        this.payload = payload;
        this.anonymousUser = payload != null && "true".equals(trimmed(MiniJson.topLevel(payload, "is_anonymous")));
    }

    private static String trimmed(String s) {
        return s == null ? null : s.trim();
    }

    /** True if this is a logged-in user's token (has a sub and is not a project key). */
    public boolean isUserSession() {
        return sub != null && !"anon".equals(role) && !"service_role".equals(role);
    }

    /** Returns null if the string is not a decodable Supabase JWT. */
    public static Jwt parse(String token) {
        if (token == null) return null;
        token = token.trim();
        if (token.regionMatches(true, 0, "Bearer ", 0, 7)) {
            token = token.substring(7).trim();
        }
        String[] parts = token.split("\\.");
        if (parts.length < 2) return null;
        try {
            String payload = new String(
                    Base64.getUrlDecoder().decode(pad(parts[1])),
                    StandardCharsets.UTF_8);
            String sub = MiniJson.topLevelString(payload, "sub");
            String role = MiniJson.topLevelString(payload, "role");
            // Project keys (anon / service_role) carry a role but no sub; user
            // sessions carry both. Anything with neither is not a Supabase JWT.
            if (sub == null && role == null) return null;

            String email = blankToNull(MiniJson.topLevelString(payload, "email"));
            String phone = blankToNull(MiniJson.topLevelString(payload, "phone"));
            long exp = parseLong(MiniJson.topLevel(payload, "exp"));

            String appMeta = MiniJson.topLevel(payload, "app_metadata");
            String userMeta = MiniJson.topLevel(payload, "user_metadata");

            String name = firstString(userMeta, "full_name", "name", "display_name", "username", "user_name");
            if (email == null) email = blankToNull(MiniJson.topLevelString(userMeta, "email"));

            String[] ar = resolveAppRole(payload, appMeta, userMeta);
            return new Jwt(sub, email, phone, role, exp, name, ar[0], ar[1], payload);
        } catch (RuntimeException e) {
            return null;
        }
    }

    /**
     * Application role, in order of trust:
     *   1. app_metadata.role / app_metadata.roles  (server-side only)
     *   2. top-level user_role claim                (Supabase custom access token hook convention)
     *   3. user_metadata.role                       (USER-EDITABLE via auth.updateUser!)
     */
    private static String[] resolveAppRole(String payload, String appMeta, String userMeta) {
        String r = roleIn(appMeta);
        if (r != null) return new String[]{r, "app_metadata"};
        r = blankToNull(MiniJson.topLevelString(payload, "user_role"));
        if (r != null) return new String[]{r, "user_role claim"};
        r = roleIn(userMeta);
        if (r != null) return new String[]{r, "user_metadata"};
        return new String[]{null, null};
    }

    private static String roleIn(String obj) {
        if (obj == null) return null;
        String r = blankToNull(MiniJson.topLevelString(obj, "role"));
        if (r != null) return r;
        List<String> roles = MiniJson.asStringArray(MiniJson.topLevel(obj, "roles"));
        if (roles != null && !roles.isEmpty()) return String.join(",", roles);
        return null;
    }

    private static String firstString(String obj, String... keys) {
        if (obj == null) return null;
        for (String k : keys) {
            String v = blankToNull(MiniJson.topLevelString(obj, k));
            if (v != null) return v;
        }
        return null;
    }

    public boolean isExpired() {
        return expEpochSeconds > 0 && expEpochSeconds * 1000L < System.currentTimeMillis();
    }

    /** Human-readable time to expiry, e.g. "exp in 54m" or "EXPIRED". */
    public String expiryDescription() {
        if (expEpochSeconds <= 0) return "?";
        long secs = expEpochSeconds - System.currentTimeMillis() / 1000L;
        if (secs <= 0) return "EXPIRED";
        long m = secs / 60;
        if (m < 60) return "exp in " + m + "m";
        return "exp in " + (m / 60) + "h" + (m % 60) + "m";
    }

    private static String pad(String b64url) {
        int m = b64url.length() % 4;
        if (m == 0) return b64url;
        return b64url + "====".substring(m);
    }

    private static long parseLong(String raw) {
        if (raw == null) return 0L;
        try {
            return (long) Double.parseDouble(raw.trim());
        } catch (NumberFormatException e) {
            return 0L;
        }
    }

    private static String blankToNull(String s) {
        return s == null || s.isBlank() ? null : s;
    }
}
