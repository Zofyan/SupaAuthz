package nl.resync.supaauthz;

import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * One authenticated session, auto-discovered from traffic and keyed by the JWT
 * `sub`. `accessToken` only moves forward: a token replaces the stored one
 * when its exp is equal to or later than the stored exp (see IdentityStore).
 */
public final class Identity {

    /** Where a token was seen. */
    public static final String SRC_HEADER = "request header";
    public static final String SRC_AUTH = "auth response";
    public static final String SRC_REFRESH = "SupaAuthz refresh";

    private static final DateTimeFormatter HHMM = DateTimeFormatter.ofPattern("HH:mm");

    public final String sub;          // stable key across refreshes
    /** Supabase project host this session belongs to (lower case); its tokens are only ever sent there. */
    public volatile String host;
    /** True for a signInAnonymously() session: a real user row, but nobody logged in. */
    public volatile boolean anonymousUser;
    public volatile String label;     // editable display name
    public volatile String email;
    public volatile String phone;
    public volatile String name;      // from user_metadata (full_name, name, ...)
    public volatile String role;      // Postgres role, "authenticated" for real users
    public volatile String appRole;   // application role from the JWT metadata, may be null
    public volatile String appRoleSource; // app_metadata / user_role claim / user_metadata
    public volatile String roleOverride;  // set by hand in the UI; wins over appRole
    public volatile String accessToken;
    /** Decoded payload of the current access token (for the org claim path). */
    public volatile String claims;
    public volatile long   expEpochSeconds;
    public volatile boolean active = true; // included in cross-identity testing
    public final long discoveredAt = System.currentTimeMillis();
    public volatile long lastSeen = System.currentTimeMillis();

    // ---- access token history ------------------------------------------
    /** How many distinct access tokens were adopted for this identity (the first one counts). */
    public volatile int tokenUpdates;
    /** When the current access token was adopted (epoch millis). */
    public volatile long tokenUpdatedAt;
    /** Where the current access token was seen: SRC_HEADER, SRC_AUTH or SRC_REFRESH. */
    public volatile String tokenSource;
    /** Access token the server rejected (401 "JWT expired" etc.); treated as unusable until replaced. */
    public volatile String rejectedAccessToken;
    public volatile String rejectedReason;
    public volatile long rejectedAt;

    // ---- refresh token --------------------------------------------------
    /** Latest refresh token paired with the current access token, or null if none seen. */
    public volatile String refreshToken;
    public volatile String refreshTokenSource;
    public volatile long refreshTokenSeenAt;
    /** Set when the stored refresh token is known to be dead (used, revoked, logged out). Cleared by a new one. */
    public volatile String refreshProblem;
    /** Last transient refresh failure (network, 5xx, 429), for back-off. */
    public volatile String lastRefreshError;
    public volatile long lastRefreshFailedAt;
    /** How many times SupaAuthz itself refreshed this session. */
    public volatile int extensionRefreshes;
    public volatile long lastExtensionRefreshAt;
    /**
     * Refresh tokens SupaAuthz spent itself. If the browser later presents one of
     * these, the engine swaps in the current one so the browser does not trip
     * Supabase's reuse detection (which would revoke the whole session).
     */
    final Set<String> spentByExtension = ConcurrentHashMap.newKeySet();
    /** Serialises refresh attempts for this identity (separate from the observe lock). */
    final Object refreshLock = new Object();

    public Identity(String sub, String label) {
        this.sub = sub;
        this.label = label;
    }

    public String authorizationHeader() {
        return "Bearer " + accessToken;
    }

    /** True if the token expires within marginSeconds of nowMillis (or already has). No exp = never. */
    public boolean isExpired(long marginSeconds, long nowMillis) {
        long exp = expEpochSeconds;
        return exp > 0 && exp * 1000L <= nowMillis + marginSeconds * 1000L;
    }

    /** True if the server already rejected the current access token. */
    public boolean currentTokenRejected() {
        String t = accessToken;
        return t != null && t.equals(rejectedAccessToken);
    }

    /** True if a refresh token is stored and not known to be dead. */
    public boolean canRefresh() {
        return refreshToken != null && refreshProblem == null;
    }

    /** "15:02" (local time) or "?" if the token has no exp. */
    public String expiryClock() {
        long exp = expEpochSeconds;
        return exp > 0 ? clock(exp * 1000L) : "?";
    }

    static String clock(long epochMillis) {
        if (epochMillis <= 0) return "?";
        return HHMM.format(Instant.ofEpochMilli(epochMillis).atZone(ZoneId.systemDefault()));
    }

    /** Role used for display and comparison: manual override, then app role, then Postgres role. */
    public String effectiveRole() {
        String o = roleOverride;
        if (o != null && !o.isBlank()) return o.trim();
        if (appRole != null) return appRole;
        return role == null || role.isEmpty() ? "?" : role;
    }

    /** Where effectiveRole() came from. */
    public String effectiveRoleSource() {
        String o = roleOverride;
        if (o != null && !o.isBlank()) return "manual";
        if (appRole != null) return appRoleSource;
        return "JWT role (no app role found)";
    }

    /** Email, else display name, else phone, else a short sub. */
    public String contact() {
        if (email != null) return email;
        if (name != null) return name;
        if (phone != null) return phone;
        if (anonymousUser) return "anonymous sign-in";
        return "sub " + (sub.length() > 8 ? sub.substring(0, 8) + "…" : sub);
    }

    /**
     * Who this is, for findings and explanations, e.g.
     * "Identity 1 (alice@example.com, role admin)". A role taken from user_metadata is
     * flagged, because users can edit that themselves.
     */
    public String who() {
        String r = effectiveRole();
        String src = effectiveRoleSource();
        String flag = "user_metadata".equals(src) ? " from user_metadata" : "";
        return label + " (" + contact() + ", role " + r + flag + ")";
    }
}
