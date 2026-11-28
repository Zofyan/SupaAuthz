package nl.resync.supaauthz;

import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;

import java.nio.charset.StandardCharsets;
import java.util.function.Consumer;
import java.util.function.Function;

/**
 * Keeps an identity's access token usable before a replay.
 *
 * If the token expires within EXPIRY_MARGIN_SECONDS (or the server already
 * rejected it), and a refresh token for that session was captured, it does what
 * supabase-js does: POST /auth/v1/token?grant_type=refresh_token with the
 * project's apikey. The new pair goes through IdentityStore like any other
 * observed session (newest exp wins).
 *
 * Supabase rotates refresh tokens. Spending the browser's refresh token once is
 * tolerated (reusing the parent of the active token returns the active one),
 * but if SupaAuthz refreshes twice while that browser is idle, the browser's
 * next refresh is a reuse and Supabase revokes the whole session. AuthzEngine
 * prevents that by swapping a token SupaAuthz already spent for the current one
 * when the browser presents it (see Identity.spentByExtension).
 */
final class TokenRefresher {

    static final long EXPIRY_MARGIN_SECONDS = 30;
    /** After a transient failure (network, 5xx, 429), do not retry for this long. */
    static final long RETRY_BACKOFF_MS = 60_000;

    static final String REFRESH_PATH = "/auth/v1/token?grant_type=refresh_token";

    /** Result of ensureUsable: either usable, or a reason to skip. */
    static final class Outcome {
        final boolean usable;
        final boolean refreshed; // true if SupaAuthz refreshed the token during this call
        final String reason;     // why it is not usable (null when usable)

        private Outcome(boolean usable, boolean refreshed, String reason) {
            this.usable = usable;
            this.refreshed = refreshed;
            this.reason = reason;
        }

        static Outcome ok(boolean refreshed) { return new Outcome(true, refreshed, null); }
        static Outcome skip(String reason) { return new Outcome(false, false, reason); }
    }

    private final IdentityStore store;
    private final Function<HttpRequest, HttpResponse> sender;
    private final Consumer<String> log;

    TokenRefresher(IdentityStore store, Function<HttpRequest, HttpResponse> sender, Consumer<String> log) {
        this.store = store;
        this.sender = sender;
        this.log = log;
    }

    static boolean needsRefresh(Identity id, long nowMillis) {
        return id.isExpired(EXPIRY_MARGIN_SECONDS, nowMillis) || id.currentTokenRejected();
    }

    /**
     * Makes sure the identity's token can be used for a replay to `service`,
     * refreshing it if needed and allowed. Never throws.
     */
    Outcome ensureUsable(Identity id, HttpService service, boolean autoRefresh) {
        if (!needsRefresh(id, System.currentTimeMillis())) return Outcome.ok(false);
        if (!autoRefresh) return Outcome.skip(problem(id) + "; auto-refresh is off");

        synchronized (id.refreshLock) {
            // Another replay thread, or the browser, may have delivered a fresh token meanwhile.
            long now = System.currentTimeMillis();
            if (!needsRefresh(id, now)) return Outcome.ok(false);
            String why = problem(id);

            String rt = id.refreshToken;
            if (rt == null) return Outcome.skip(why + "; no refresh token was seen for this identity");
            if (id.refreshProblem != null) {
                return Outcome.skip(why + "; the stored refresh token is unusable (" + id.refreshProblem + ")");
            }
            if (id.lastRefreshFailedAt > 0 && now - id.lastRefreshFailedAt < RETRY_BACKOFF_MS) {
                return Outcome.skip(why + "; the last refresh attempt failed (" + id.lastRefreshError
                        + "), next attempt after " + Identity.clock(id.lastRefreshFailedAt + RETRY_BACKOFF_MS));
            }
            // A refresh token is only ever sent to the project it came from.
            if (service == null) return Outcome.skip(why + "; no Supabase host to send the refresh to");
            if (!IdentityStore.sameHost(id, SupabaseDetector.projectKey(service))) {
                return Outcome.skip(why + "; this session belongs to " + id.host + ", so it is not refreshed against " + service.host());
            }
            String apikey = store.anonKey(id.host);
            if (apikey == null) return Outcome.skip(why + "; the project's anon key has not been seen, so no refresh can be sent");

            HttpResponse resp;
            try {
                HttpRequest req = HttpRequest.httpRequest(service, buildRefreshRequest(hostHeader(service), apikey, rt));
                resp = sender.apply(req);
            } catch (RuntimeException e) {
                return transientFailure(id, why, "request failed: " + e.getMessage());
            }
            if (resp == null) return transientFailure(id, why, "no response");

            int sc = resp.statusCode();
            String body = resp.bodyToString();
            if (sc >= 200 && sc < 300) {
                String at = MiniJson.topLevelString(body, "access_token");
                String newRt = MiniJson.topLevelString(body, "refresh_token");
                if (at == null) return transientFailure(id, why, sc + " without an access_token");
                // Spent now, whatever happens next: the browser may still present it.
                id.spentByExtension.add(rt);
                store.observeSession(at, newRt, Identity.SRC_REFRESH, id.host);
                if (!at.equals(id.accessToken)) {
                    return Outcome.skip(why + "; the refreshed token was not newer than the stored one");
                }
                id.extensionRefreshes++;
                id.lastExtensionRefreshAt = System.currentTimeMillis();
                store.touch();
                log.accept("SupaAuthz: refreshed the session of " + id.who()
                        + ", new token valid until " + id.expiryClock() + ".");
                return Outcome.ok(true);
            }

            String failure = failureReason(sc, body);
            if (isPermanentFailure(sc, body)) {
                store.markRefreshDead(id, rt, "refresh rejected: " + failure);
                log.accept("SupaAuthz: refresh for " + id.who() + " was rejected: " + failure);
                return Outcome.skip(why + "; automatic refresh was rejected (" + failure + ")");
            }
            return transientFailure(id, why, failure);
        }
    }

    private Outcome transientFailure(Identity id, String why, String failure) {
        id.lastRefreshError = failure;
        id.lastRefreshFailedAt = System.currentTimeMillis();
        store.touch();
        log.accept("SupaAuthz: refresh for " + id.who() + " failed: " + failure);
        return Outcome.skip(why + "; automatic refresh failed (" + failure + ")");
    }

    /** "token expired at 15:02" or "token was rejected at 15:04 (401: JWT expired)". */
    static String problem(Identity id) {
        if (id.currentTokenRejected()) {
            return "token was rejected at " + Identity.clock(id.rejectedAt) + " (" + id.rejectedReason + ")";
        }
        return "token expired at " + id.expiryClock();
    }

    // ---- pure helpers (unit-testable without Burp) ----------------------

    static String buildRefreshRequest(String host, String apikey, String refreshToken) {
        String body = "{\"refresh_token\":\"" + jsonEscape(refreshToken) + "\"}";
        int len = body.getBytes(StandardCharsets.UTF_8).length;
        return "POST " + REFRESH_PATH + " HTTP/1.1\r\n"
                + "Host: " + host + "\r\n"
                + "apikey: " + apikey + "\r\n"
                + "Content-Type: application/json;charset=UTF-8\r\n"
                + "Accept: application/json\r\n"
                + "X-Client-Info: supaauthz\r\n"
                + "Content-Length: " + len + "\r\n"
                + "\r\n"
                + body;
    }

    static String hostHeader(HttpService s) {
        int port = s.port();
        boolean dflt = (s.secure() && port == 443) || (!s.secure() && port == 80) || port <= 0;
        return dflt ? s.host() : s.host() + ":" + port;
    }

    /**
     * Rejections of the refresh token itself are permanent for that token
     * (refresh_token_already_used, refresh_token_not_found, session_not_found,
     * ...). Rate limits, server errors and API-key problems are not the token's
     * fault, so they are transient.
     */
    static boolean isPermanentFailure(int sc, String body) {
        if (sc == 429 || sc >= 500 || sc < 400) return false;
        String b = body == null ? "" : body.toLowerCase();
        return !(b.contains("api key") || b.contains("apikey"));
    }

    /** "400 Invalid Refresh Token: Already Used (refresh_token_already_used)". */
    static String failureReason(int sc, String body) {
        String msg = firstNonBlank(
                MiniJson.topLevelString(body, "msg"),
                MiniJson.topLevelString(body, "error_description"),
                MiniJson.topLevelString(body, "message"),
                MiniJson.topLevelString(body, "error"));
        String code = MiniJson.topLevelString(body, "error_code");
        StringBuilder b = new StringBuilder().append(sc);
        if (msg != null) b.append(' ').append(msg);
        if (code != null && (msg == null || !msg.contains(code))) b.append(" (").append(code).append(')');
        return b.toString();
    }

    /** refresh_token from a {"refresh_token":"..."} request body, or null. */
    static String refreshTokenFromBody(String body) {
        return MiniJson.topLevelString(body, "refresh_token");
    }

    private static String firstNonBlank(String... values) {
        for (String v : values) if (v != null && !v.isBlank()) return v;
        return null;
    }

    private static String jsonEscape(String s) {
        StringBuilder b = new StringBuilder(s.length() + 8);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '"' || c == '\\') b.append('\\').append(c);
            else if (c < 0x20) b.append(String.format("\\u%04x", (int) c));
            else b.append(c);
        }
        return b.toString();
    }
}
