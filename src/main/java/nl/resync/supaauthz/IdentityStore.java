package nl.resync.supaauthz;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Thread-safe registry of discovered identities (keyed by sub) plus each
 * project's anon key. Auto-population from traffic lives here so the UI stays
 * dumb.
 *
 * Everything is tied to the Supabase project host it was seen on: an identity
 * is only replayed against its own host, and each host has its own anon key.
 * Without that, a second Supabase project in the proxied browser would
 * overwrite the anon key and receive the first project's user tokens.
 *
 * Supabase has two key formats:
 *   - legacy: anon / service_role keys are JWTs (role claim, no sub)
 *   - new:    sb_publishable_... / sb_secret_... opaque strings (not JWTs)
 * Both are handled; see observeRaw().
 */
public final class IdentityStore {

    public static final String PUBLISHABLE_PREFIX = "sb_publishable_";
    public static final String SECRET_PREFIX = "sb_secret_";

    private final ConcurrentHashMap<String, Identity> bySub = new ConcurrentHashMap<>();
    private final AtomicInteger labelSeq = new AtomicInteger(1);

    /** Bumped on any meaningful change, so the UI only refreshes when needed. */
    public final AtomicLong version = new AtomicLong();

    /** Per project host: its public key, a legacy anon JWT or an sb_publishable_ key. */
    private final ConcurrentHashMap<String, String> anonKeys = new ConcurrentHashMap<>();

    /** Set once a privileged key (service_role JWT or sb_secret_ key) is seen in client traffic. */
    public volatile boolean serviceRoleSeen = false;

    /** Which privileged key kind was seen and where, for the banner ("service_role JWT on abc.supabase.co"). */
    public volatile String privilegedKeyKind;

    /**
     * Entry point for raw header values. Handles "Bearer " prefixes, the new
     * opaque key formats and JWTs.
     *
     * @param fromApikeyHeader true when the value came from the apikey header.
     *        An sb_publishable_ key is only accepted as the anon key from there.
     * @param source where it was seen (Identity.SRC_*), recorded on token updates.
     * @param host the Supabase project host the value was sent to.
     * @param adoptUserToken false to only pick up project keys (anon key,
     *        privileged-key warning) and leave user sessions alone. Request
     *        headers are untrusted until the server has accepted them: a JWT
     *        edited in Repeater must not replace a user's real token.
     */
    public Identity observeRaw(String raw, boolean fromApikeyHeader, String source, String host, boolean adoptUserToken) {
        if (raw == null) return null;
        String v = stripBearer(raw).trim();
        if (v.isEmpty()) return null;
        String h = Projects.norm(host);

        if (v.startsWith(SECRET_PREFIX)) {
            flagPrivileged("sb_secret_ key", h);
            return null;
        }
        if (v.startsWith(PUBLISHABLE_PREFIX)) {
            if (fromApikeyHeader) setAnonKey(h, v);
            return null;
        }
        Jwt jwt = Jwt.parse(v);
        if (jwt == null) return null;
        if (jwt.isUserSession() && !adoptUserToken) return null;
        return observe(jwt, v, source, h);
    }

    /**
     * Upsert from a decoded JWT. Returns the Identity if it is a real user
     * session, or null for anon/service_role keys (handled as side effects).
     *
     * Newest token wins by expiry: the stored token is only replaced when the
     * new one's exp is equal to or later than the stored exp. An old request
     * resent from Repeater therefore never overwrites a fresher token (or the
     * role that came with it). One exception: a stored token the server has
     * rejected is replaced by any other token, whatever its exp, so an identity
     * can always recover.
     *
     * Only call this with a token the server has accepted or issued itself
     * (see AuthzEngine.learnUserToken); request headers alone prove nothing.
     * Returns null for a user token of another project than the identity's.
     */
    public Identity observe(Jwt jwt, String rawToken, String source, String host) {
        if (jwt == null || rawToken == null) return null;
        String role = jwt.role == null ? "" : jwt.role;
        String h = Projects.norm(host);

        if (role.equals("anon")) {
            setAnonKey(h, rawToken);
            return null;
        }
        if (role.equals("service_role")) {
            flagPrivileged("service_role JWT", h);
            return null;
        }
        if (jwt.sub == null) return null; // some other project-level JWT, not a user session
        if (h.isEmpty()) return null;     // a session that cannot be tied to a project is not kept

        // Treat everything else with a sub (typically "authenticated") as a user.
        Identity id = bySub.computeIfAbsent(jwt.sub,
                s -> { version.incrementAndGet(); return new Identity(s, "Identity " + labelSeq.getAndIncrement()); });
        long now = System.currentTimeMillis();
        synchronized (id) {
            // An identity belongs to the project it was first seen on, for good. The
            // same sub on another project (staging restored from production) is left
            // alone: adopting it would move this identity, and with it the refresh
            // token of the first project, to the second one.
            if (id.host == null) {
                id.host = h;
            } else if (!id.host.equals(h)) {
                return null;
            }
            id.lastSeen = now;
            String current = id.accessToken;
            boolean currentRejected = current != null && current.equals(id.rejectedAccessToken);
            if (rawToken.equals(current)) {
                // Same token again. Callers only get here with a token the server just
                // accepted or issued, so an earlier rejection (clock skew) is over.
                if (currentRejected) clearRejection(id);
                return id;
            }
            if (current != null && !currentRejected && jwt.expEpochSeconds < id.expEpochSeconds) return id; // older: ignore
            if (rawToken.equals(id.rejectedAccessToken)) clearRejection(id); // accepted after all

            id.email = jwt.email != null ? jwt.email : id.email;
            id.phone = jwt.phone != null ? jwt.phone : id.phone;
            id.name = jwt.name != null ? jwt.name : id.name;
            id.role = role;
            id.anonymousUser = jwt.anonymousUser;
            // The adopted token's role wins: a promotion or demotion shows up after refresh.
            id.appRole = jwt.appRole;
            id.appRoleSource = jwt.appRoleSource;
            id.accessToken = rawToken;
            id.claims = jwt.payload;
            id.expEpochSeconds = jwt.expEpochSeconds;
            id.tokenUpdates++;
            id.tokenUpdatedAt = now;
            id.tokenSource = source;
            version.incrementAndGet();
        }
        return id;
    }

    /**
     * A session as returned by /auth/v1/token, /verify, /signup or SupaAuthz's
     * own refresh: access token plus refresh token. The refresh token is only
     * stored when its access token was adopted (or is the one already held),
     * so an older pair cannot overwrite a newer refresh token.
     */
    public Identity observeSession(String accessToken, String refreshToken, String source, String host) {
        Identity id = observeRaw(accessToken, false, source, host, true);
        if (id == null || refreshToken == null || refreshToken.isBlank()) return id;
        String at = stripBearer(accessToken).trim();
        synchronized (id) {
            if (!sameHost(id, host)) return id;        // never pair a refresh token with another project
            if (!at.equals(id.accessToken)) return id; // pair is older than what we hold
            if (!refreshToken.equals(id.refreshToken)) {
                id.refreshToken = refreshToken;
                id.refreshTokenSource = source;
                id.refreshTokenSeenAt = System.currentTimeMillis();
                id.refreshProblem = null;
                id.lastRefreshError = null;
                id.lastRefreshFailedAt = 0;
                version.incrementAndGet();
            }
        }
        return id;
    }

    private void clearRejection(Identity id) {
        id.rejectedAccessToken = null;
        id.rejectedReason = null;
        id.rejectedAt = 0;
        version.incrementAndGet();
    }

    /** Marks a refresh token as dead, but only if it is still the one stored (a newer one is left alone). */
    public void markRefreshDead(Identity id, String refreshToken, String reason) {
        if (id == null || refreshToken == null) return;
        synchronized (id) {
            if (!refreshToken.equals(id.refreshToken)) return;
            id.refreshProblem = reason;
            version.incrementAndGet();
        }
    }

    /** Marks the current access token as rejected by the server, if it is still current. */
    public void markAccessTokenRejected(Identity id, String accessToken, String reason) {
        if (id == null || accessToken == null) return;
        synchronized (id) {
            if (!accessToken.equals(id.accessToken)) return;
            id.rejectedAccessToken = accessToken;
            id.rejectedReason = reason;
            id.rejectedAt = System.currentTimeMillis();
            version.incrementAndGet();
        }
    }

    /** Identity holding this refresh token now, or that SupaAuthz spent it for. */
    public Identity findByRefreshToken(String refreshToken) {
        if (refreshToken == null) return null;
        for (Identity i : bySub.values()) {
            if (refreshToken.equals(i.refreshToken) || i.spentByExtension.contains(refreshToken)) return i;
        }
        return null;
    }

    /** Active identities whose token is expired (within marginSeconds) or was rejected. */
    public List<Identity> activeWithUnusableToken(long marginSeconds) {
        long now = System.currentTimeMillis();
        List<Identity> out = new ArrayList<>();
        for (Identity i : active()) {
            if (i.accessToken != null && (i.isExpired(marginSeconds, now) || i.currentTokenRejected())) out.add(i);
        }
        return out;
    }

    /** Signals the UI that something about an identity changed outside observe(). */
    public void touch() {
        version.incrementAndGet();
    }

    // ---- anon keys --------------------------------------------------------

    /** The anon key captured for this project host, or null. */
    public String anonKey(String host) {
        return anonKeys.get(Projects.norm(host));
    }

    /** True if the anon key captured for this host is a legacy JWT (vs an sb_publishable_ key). */
    public boolean anonKeyIsJwt(String host) {
        String k = anonKey(host);
        return k != null && Jwt.parse(k) != null;
    }

    /** True if an anon key was captured for any project. */
    public boolean anyAnonKey() {
        return !anonKeys.isEmpty();
    }

    // ---- lookup -----------------------------------------------------------

    /**
     * Which identity does this request's Authorization bearer belong to? Only
     * an identity of the same project host matches; the bearer is matched by
     * its sub, so a refreshed (or resent older) token still maps to its user.
     */
    public Identity matchByAuthorization(String authorizationHeaderValue, String host) {
        Jwt jwt = Jwt.parse(authorizationHeaderValue);
        if (jwt == null || jwt.sub == null) return null;
        Identity id = bySub.get(jwt.sub);
        return id != null && sameHost(id, host) ? id : null;
    }

    static boolean sameHost(Identity id, String host) {
        String h = id.host;
        return h != null && h.equals(Projects.norm(host));
    }

    /** Every identity ticked Active, whatever its project. */
    public List<Identity> active() {
        List<Identity> out = new ArrayList<>();
        for (Identity i : bySub.values()) if (i.active) out.add(i);
        return out;
    }

    /** Active identities of one project host: the only ones that may be replayed against it. */
    public List<Identity> active(String host) {
        List<Identity> out = new ArrayList<>();
        for (Identity i : bySub.values()) if (i.active && sameHost(i, host)) out.add(i);
        return out;
    }

    /** Identity by JWT sub, or null. */
    public Identity get(String sub) {
        return sub == null ? null : bySub.get(sub);
    }

    public List<Identity> all() {
        return new ArrayList<>(bySub.values());
    }

    /** Forgets an identity (it comes back if its session is seen in Proxy traffic again). */
    public void remove(String sub) {
        if (sub != null && bySub.remove(sub) != null) version.incrementAndGet();
    }

    // ---- internals ------------------------------------------------------

    private void setAnonKey(String host, String key) {
        if (host.isEmpty()) return;
        if (!key.equals(anonKeys.put(host, key))) version.incrementAndGet();
    }

    private synchronized void flagPrivileged(String kind, String host) {
        String what = host.isEmpty() ? kind : kind + " on " + host;
        if (!serviceRoleSeen) version.incrementAndGet();
        serviceRoleSeen = true;
        if (privilegedKeyKind == null) {
            privilegedKeyKind = what;
        } else if (!privilegedKeyKind.contains(what)) {
            privilegedKeyKind = privilegedKeyKind + " + " + what;
            version.incrementAndGet();
        }
    }

    static String stripBearer(String v) {
        if (v == null) return null;
        v = v.trim();
        return v.regionMatches(true, 0, "Bearer ", 0, 7) ? v.substring(7).trim() : v;
    }
}
