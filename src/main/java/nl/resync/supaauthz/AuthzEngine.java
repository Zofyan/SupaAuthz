package nl.resync.supaauthz;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.handler.HttpHandler;
import burp.api.montoya.http.handler.HttpRequestToBeSent;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.handler.RequestToBeSentAction;
import burp.api.montoya.http.handler.ResponseReceivedAction;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;
import java.util.function.IntSupplier;

/**
 * The core. As an HttpHandler it:
 *   1. learns identities + anon key from traffic (newest token by exp wins,
 *      refresh tokens are captured from auth responses),
 *   2. for each in-scope data request made by a known identity, replays it as
 *      every OTHER active identity and as anon, then records findings.
 *
 * Expired tokens: before a replay, an identity whose token expires within 30s
 * (or was rejected) is refreshed if a refresh token is known and auto-refresh
 * is on; otherwise the replay is not sent and a SKIPPED finding is recorded.
 * A replay whose token is rejected anyway (clock skew) is refreshed and retried
 * once, else recorded as ERROR. A 401 for a dead token is never SECURE.
 *
 * Replays go out via api.http().sendRequest() which re-enters this handler as
 * ToolType.EXTENSIONS; we only ever act on PROXY/REPEATER traffic, so no loops.
 *
 * Two rules keep it inside the engagement and keep its state trustworthy:
 *   - Only ACTIVE projects (see Projects) are learned from, replayed against
 *     or refreshed against, and an identity's tokens only go to its own host.
 *   - A user token is adopted only from a Proxy request the server accepted
 *     (or from an auth response). A JWT edited in Repeater, or one the server
 *     answered with an error, never replaces a user's real token.
 *
 * Findings keep their request/response pairs in Burp temp files (see stored),
 * so thousands of findings with large bodies do not sit in memory.
 */
public final class AuthzEngine implements HttpHandler {

    public static final class Settings {
        public volatile boolean enabled = true;
        public volatile boolean autoTest = true;
        public volatile boolean testMutations = false; // auto-replay PATCH/POST/DELETE (DANGEROUS)
        public volatile boolean autoTestRpc = false;   // auto-replay /rest/v1/rpc/* POSTs (can have side effects)
        public volatile boolean anonTest = true;
        /** Refresh an identity's expired token with its captured refresh token before replaying. */
        public volatile boolean autoRefresh = true;
        /** Ignore everything that is not in Burp's target scope, also on active projects. */
        public volatile boolean scopeOnly = false;
        /**
         * Send each table read again as its own user without the app's filters and
         * with select=*, once per endpoint pattern. Reads only, at most two requests.
         */
        public volatile boolean tamperTest = true;
        public volatile int maxFindings = 5000;
        /**
         * Requests with a larger body are never auto-tested. Deduplication hashes the
         * whole body on Burp's HTTP thread, and replaying an upload once per identity
         * is rarely what the tester wants. The right-click action has no limit.
         */
        public volatile int maxAutoTestBodyBytes = 1 << 20;
    }

    private final MontoyaApi api;
    private final IdentityStore identities;
    private final SupabaseDetector detector;
    private final Projects projects;
    private final ResponseComparator comparator = new ResponseComparator();
    public final Settings settings = new Settings();

    private final Consumer<Finding> onFinding;
    private final Runnable onIdentitiesChanged;

    private final ExecutorService pool = Executors.newFixedThreadPool(4);
    private final Set<String> testedSignatures = ConcurrentHashMap.newKeySet();
    private final Set<String> tamperedPatterns = ConcurrentHashMap.newKeySet();
    private final TokenRefresher refresher;
    private final CoverageTracker coverage;

    /**
     * How many findings are listed right now; set by the tab. Past maxFindings a new
     * finding is dropped, so its messages are not written to a temp file first.
     */
    public volatile IntSupplier recordedFindings = () -> 0;
    private final AtomicBoolean tempFileWarned = new AtomicBoolean();

    public AuthzEngine(MontoyaApi api, IdentityStore identities, SupabaseDetector detector,
                       Projects projects, CoverageTracker coverage,
                       Consumer<Finding> onFinding, Runnable onIdentitiesChanged) {
        this.api = api;
        this.identities = identities;
        this.detector = detector;
        this.projects = projects;
        this.coverage = coverage;
        this.onFinding = onFinding;
        this.onIdentitiesChanged = onIdentitiesChanged;
        this.refresher = new TokenRefresher(identities,
                r -> api.http().sendRequest(r).response(),
                msg -> api.logging().logToOutput(msg));
    }

    @Override
    public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent req) {
        if (settings.enabled && fromUser(req) && detector.isSupabaseHost(req)) {
            String host = SupabaseDetector.host(req);
            boolean proxy = req.toolSource().isFromTool(ToolType.PROXY);
            // Registers the project. At this point only Burp's scope or a host the tester
            // added can activate it: the bearer is unverified until the server answers.
            boolean active = projects.observe(host, false, trusted(req));
            // Only what the app itself sends is learned from. In Repeater the tester
            // edits keys and tokens on purpose; that must not change SupaAuthz's state.
            if (active && proxy && allowedByScope(req)) {
                // Project keys only (anon key, privileged-key warning). User tokens wait for the response.
                learnProjectKeys(req, host);
            }
            // Keeping the browser's session alive is not testing, so it ignores "Only in
            // Burp scope" and the active flag: if SupaAuthz spent this session's refresh
            // token earlier, the browser must still get the current one or it is logged out.
            // The token only ever goes back to the project it came from.
            if (proxy && detector.isRefreshRequest(req)) {
                HttpRequest synced = syncBrowserRefresh(req);
                if (synced != null) return RequestToBeSentAction.continueWith(synced);
            }
        }
        return RequestToBeSentAction.continueWith(req);
    }

    @Override
    public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived resp) {
        if (!settings.enabled) return ResponseReceivedAction.continueWith(resp);

        HttpRequest req = resp.initiatingRequest();
        if (!fromUser(resp) || req == null) return ResponseReceivedAction.continueWith(resp);
        if (!detector.isSupabaseHost(req)) return ResponseReceivedAction.continueWith(resp);
        String host = SupabaseDetector.host(req);
        boolean proxy = resp.toolSource().isFromTool(ToolType.PROXY);

        // A project nobody chose yet becomes active on the first proof of a logged-in
        // user in the app's own traffic: a login response, or a request whose bearer
        // the server verified and accepted. Never from Repeater, never from a header alone.
        if (!projects.isActive(host)) {
            boolean userSeen = proxy && (!settings.scopeOnly || inScope(req)) && provesUserSession(req, resp);
            if (!projects.observe(host, userSeen, trusted(req))) return ResponseReceivedAction.continueWith(resp);
            if (proxy && allowedByScope(req)) learnProjectKeys(req, host); // the request went out before activation
        }

        // Capture fresher tokens from auth responses (login + refresh), and
        // notice refresh tokens that died in the browser (failed refresh, logout).
        // Session upkeep is not testing, so it is not limited by "Only in Burp scope".
        if (detector.isAuthRequest(req)) {
            if (proxy) learnUserToken(req, resp, host);
            learnFromAuthResponse(req, resp, host);
            return ResponseReceivedAction.continueWith(resp);
        }
        if (!allowedByScope(req)) return ResponseReceivedAction.continueWith(resp);

        if (detector.isDataRequest(req)) {
            if (proxy) learnUserToken(req, resp, host);
            Identity ownerId = identities.matchByAuthorization(req.headerValue("Authorization"), host);
            String reason = settings.autoTest ? maybeTest(req, resp, ownerId) : CoverageTracker.R_AUTOTEST_OFF;
            // Everything seen is recorded, tested or not, for the coverage view.
            coverage.observe(detector.coverageResource(req), detector.endpointPattern(req), req.method(),
                    sender(req, ownerId), req.path(), resp.statusCode(), reason);
        } else if (detector.isFunction(req)) {
            // Edge functions are never replayed automatically, but they must show up as untested.
            Identity ownerId = identities.matchByAuthorization(req.headerValue("Authorization"), host);
            coverage.observe(detector.coverageResource(req), detector.endpointPattern(req), req.method(),
                    sender(req, ownerId), req.path(), resp.statusCode(), CoverageTracker.R_FUNCTION);
        }
        return ResponseReceivedAction.continueWith(resp);
    }

    // ---- scope ----------------------------------------------------------

    private boolean allowedByScope(HttpRequest req) {
        return !settings.scopeOnly || inScope(req);
    }

    private static boolean inScope(HttpRequest req) {
        try {
            return req.isInScope();
        } catch (RuntimeException e) {
            return false;
        }
    }

    /** The tester pointed at this host: it is in Burp's target scope, or was added as a self-hosted host. */
    private boolean trusted(HttpRequest req) {
        return inScope(req) || detector.isExtraHost(req);
    }

    /**
     * True if this exchange proves a logged-in user on the project: a login or
     * refresh response carrying a user session, or a request with a user bearer
     * to an endpoint that verifies it, answered without an error.
     */
    private boolean provesUserSession(HttpRequest req, HttpResponse resp) {
        int sc = resp.statusCode();
        if (detector.isAuthRequest(req) && sc >= 200 && sc < 300) {
            Jwt issued = Jwt.parse(MiniJson.topLevelString(resp.bodyToString(), "access_token"));
            if (issued != null && issued.isUserSession()) return true;
        }
        if (sc >= 400 || !detector.verifiesBearer(req)) return false;
        Jwt bearer = Jwt.parse(req.headerValue("Authorization"));
        return bearer != null && bearer.isUserSession();
    }

    // ---- learning -------------------------------------------------------

    /** Anon key and privileged-key warning, from outgoing headers. Never adopts a user token. */
    private void learnProjectKeys(HttpRequest req, String host) {
        long before = identities.version.get();
        // Handles legacy JWT keys and the new sb_publishable_ / sb_secret_ format.
        identities.observeRaw(req.headerValue("apikey"), true, Identity.SRC_HEADER, host, false);
        identities.observeRaw(req.headerValue("Authorization"), false, Identity.SRC_HEADER, host, false);
        if (identities.version.get() != before) onIdentitiesChanged.run();
    }

    /**
     * Adopts the bearer of a Proxy request, but only when the endpoint verifies
     * the JWT (see SupabaseDetector.verifiesBearer) and answered without an
     * error: then the token is genuine. Requests that got an error are skipped
     * (the token may be the reason). Endpoints that ignore the bearer, such as
     * /auth/v1/settings, /auth/v1/token or a public-bucket URL, prove nothing
     * about it, so a forged token sent there is never adopted.
     */
    private void learnUserToken(HttpRequest req, HttpResponse resp, String host) {
        if (resp.statusCode() >= 400 || !detector.verifiesBearer(req)) return;
        long before = identities.version.get();
        identities.observeRaw(req.headerValue("Authorization"), false, Identity.SRC_HEADER, host, true);
        if (identities.version.get() != before) onIdentitiesChanged.run();
    }

    private void learnFromAuthResponse(HttpRequest req, HttpResponse resp, String host) {
        long before = identities.version.get();
        int sc = resp.statusCode();
        if (sc >= 200 && sc < 300) {
            // /token (password, refresh_token, pkce, id_token), /verify, /signup: a session object.
            String body = resp.bodyToString();
            String at = MiniJson.topLevelString(body, "access_token");
            if (at != null) {
                identities.observeSession(at, MiniJson.topLevelString(body, "refresh_token"), Identity.SRC_AUTH, host);
            }
            if (detector.isLogoutRequest(req) && !req.path().contains("scope=others")) {
                // signOut (global or local) revokes this session's refresh tokens. The
                // access token stays valid until exp; after that, replays are skipped.
                Identity id = identities.matchByAuthorization(req.headerValue("Authorization"), host);
                if (id != null) {
                    identities.markRefreshDead(id, id.refreshToken,
                            "session logged out at " + Identity.clock(System.currentTimeMillis()));
                }
            }
        } else if (detector.isRefreshRequest(req) && sc >= 400 && sc < 500 && sc != 429) {
            // The browser's own refresh failed: that refresh token is dead.
            String rt = TokenRefresher.refreshTokenFromBody(req.bodyToString());
            Identity id = identities.findByRefreshToken(rt);
            if (id != null) {
                identities.markRefreshDead(id, rt, "browser refresh rejected: "
                        + TokenRefresher.failureReason(sc, resp.bodyToString()));
            }
        }
        if (identities.version.get() != before) onIdentitiesChanged.run();
    }

    /**
     * The browser presents a refresh token that SupaAuthz already spent (it
     * refreshed this session while the tab was idle). Two or more rotations
     * behind, Supabase treats that as token reuse and revokes the whole session,
     * which logs the browser out and kills SupaAuthz's copy too. Swap in the
     * current refresh token so the browser simply continues the same session.
     * Returns the rewritten request, or null to leave it alone.
     */
    private HttpRequest syncBrowserRefresh(HttpRequest req) {
        String body = req.bodyToString();
        String presented = TokenRefresher.refreshTokenFromBody(body);
        if (presented == null) return null;
        Identity id = identities.findByRefreshToken(presented);
        if (id == null || !id.spentByExtension.contains(presented)) return null;
        if (!IdentityStore.sameHost(id, SupabaseDetector.host(req))) return null;
        String current = id.refreshToken;
        if (current == null || current.equals(presented) || id.refreshProblem != null) return null;
        api.logging().logToOutput("SupaAuthz: the browser refreshed " + id.who()
                + " with a refresh token SupaAuthz already used; sent the current one instead to keep the session alive.");
        return req.withBody(body.replace(presented, current));
    }

    // ---- testing --------------------------------------------------------

    /**
     * Why the right-click action may not test this request, or null if it may.
     * Tokens are only ever sent to an active Supabase project: without this
     * check, a misclick on any request would hand every identity's bearer token
     * to that request's host.
     */
    public String manualTestBlocker(HttpRequestResponse rr) {
        HttpRequest req = rr == null ? null : rr.request();
        if (req == null) return "there is no request";
        String host = SupabaseDetector.host(req);
        if (!detector.isSupabaseHost(req)) {
            return (host.isEmpty() ? "this host" : host) + " is not a Supabase host (add it with Add self-hosted host… if it is)";
        }
        if (!projects.isActive(host)) return host + " is not an active project (see Projects…)";
        if (settings.scopeOnly && !inScope(req)) return "the request is not in Burp's target scope";
        return null;
    }

    /**
     * Public entry for the right-click "test this request" action (allows
     * mutations). Returns null when the test was started, else why it was not.
     */
    public String testManually(HttpRequestResponse rr) {
        String blocker = manualTestBlocker(rr);
        if (blocker != null) return blocker;
        HttpRequest req = rr.request();
        HttpResponse owner = rr.response();
        Identity ownerId = identities.matchByAuthorization(req.headerValue("Authorization"), SupabaseDetector.host(req));
        pool.submit(() -> {
            runReplays(req, owner, ownerId, true, null, true);
            if (settings.tamperTest && ownerId != null && owner != null && tamperable(req, owner)) {
                runTampers(req, owner, ownerId);
            }
        });
        return null;
    }

    /**
     * The right-click action for a selection. Nothing is looked at on the calling
     * (event) thread: the checks and the tests run on the worker pool, so a large
     * selection cannot freeze Burp's UI. Requests that may not be tested are
     * logged as one line per reason.
     */
    public void testManuallyLater(List<HttpRequestResponse> selection) {
        List<HttpRequestResponse> copy = new ArrayList<>(selection);
        pool.submit(() -> {
            Map<String, Integer> skipped = new LinkedHashMap<>();
            for (HttpRequestResponse rr : copy) {
                if (Thread.currentThread().isInterrupted()) return;
                String why;
                try {
                    why = testManually(rr);
                } catch (RuntimeException e) {
                    why = "error: " + e;
                }
                if (why != null) skipped.merge(why, 1, Integer::sum);
            }
            for (Map.Entry<String, Integer> e : skipped.entrySet()) {
                api.logging().logToOutput("SupaAuthz: " + (e.getValue() == 1 ? "request" : e.getValue() + " requests")
                        + " not tested: " + e.getKey() + ".");
            }
        });
    }

    /**
     * Auto-tests the request if the rules allow it. Returns null when it was
     * submitted (or was already tested), else why it was not, for coverage.
     */
    private String maybeTest(HttpRequest req, HttpResponse ownerResp, Identity ownerId) {
        if (ownerId == null) { // request not tied to a known user session
            return sender(req, null).equals(CoverageTracker.NO_SESSION)
                    ? CoverageTracker.R_NO_SESSION : CoverageTracker.R_UNKNOWN_SESSION;
        }

        // Error baselines are useless: comparing against a 4xx/5xx owner response
        // only produces noise. The right-click action still allows it.
        int ownerStatus = ownerResp == null ? 0 : ownerResp.statusCode();
        if (ownerStatus < 200 || ownerStatus >= 300) return CoverageTracker.ownerStatus(ownerStatus);

        boolean allowed = detector.isReadOnly(req)
                || (detector.isRpc(req) && settings.autoTestRpc)
                || settings.testMutations;
        if (!allowed) return detector.isRpc(req) ? CoverageTracker.R_RPC : CoverageTracker.R_WRITE;

        // This runs on Burp's HTTP thread and the dedup key hashes the whole body, so the
        // length is checked first (no copy). A prefix hash instead would let two bodies
        // that differ further on collide, and the second would silently go untested.
        ByteArray body = req.body();
        if (body != null && body.length() > settings.maxAutoTestBodyBytes) return CoverageTracker.R_LARGE_BODY;

        String sig = req.method() + "|" + req.url() + "|"
                + bodyHash(body == null ? new byte[0] : body.getBytes()) + "|" + ownerId.sub;
        if (!testedSignatures.add(sig)) return null; // already covered

        // Tampering is about the query's shape, so once per pattern and user is enough.
        // This runs on Burp's proxy thread: the set is checked before anything is looked at.
        String tamperKey = SupabaseDetector.host(req) + "|" + ownerId.sub + "|" + detector.endpointPattern(req);
        boolean tamper = settings.tamperTest && FilterTamper.isTableRead(req.method(), req.path())
                && !tamperedPatterns.contains(tamperKey) && tamperable(req, ownerResp) && tamperedPatterns.add(tamperKey);
        pool.submit(() -> {
            runReplays(req, ownerResp, ownerId, false, null, true);
            // Not sent (token unusable): leave the pattern open for the next request.
            if (tamper && !runTampers(req, ownerResp, ownerId)) tamperedPatterns.remove(tamperKey);
        });
        return null;
    }

    /**
     * A table read that answered 2xx with what looks like JSON rows: the only
     * thing the tamper checks understand. Cheap on purpose (no parsing), it is
     * called on Burp's proxy thread.
     */
    private static boolean tamperable(HttpRequest req, HttpResponse ownerResp) {
        int sc = ownerResp.statusCode();
        if (sc < 200 || sc >= 300 || !FilterTamper.isTableRead(req.method(), req.path())) return false;
        if (ownerResp.body().length() > RowComparison.MAX_CHARS) return false;
        String body = ownerResp.bodyToString();
        for (int i = 0; i < body.length(); i++) {
            char c = body.charAt(i);
            if (!Character.isWhitespace(c)) return c == '[' || c == '{';
        }
        return false;
    }

    /**
     * Sends the owner's own read again with the query loosened (see TamperJudge):
     * once without filters, once with select=*. Same user, same project, GET only.
     * Returns false when nothing was sent for a reason that may pass (the token).
     */
    private boolean runTampers(HttpRequest req, HttpResponse ownerResp, Identity ownerId) {
        try {
            String host = SupabaseDetector.host(req);
            if (!projects.isActive(host) || !IdentityStore.sameHost(ownerId, host)) return true;
            // An identity the tester unticked is left alone: no requests as it, no refresh of its session.
            if (!ownerId.active) return true;
            String noFilters = FilterTamper.withoutFilters(req.path());
            String selectAll = FilterTamper.withSelectAll(req.path());
            if (noFilters == null && selectAll == null) return true;
            if (RowComparison.rows(ownerResp.bodyToString()) == null) return true; // not rows after all

            TokenRefresher.Outcome ready = refresher.ensureUsable(ownerId, req.httpService(), settings.autoRefresh);
            if (ready.refreshed) onIdentitiesChanged.run();
            if (!ready.usable) {
                api.logging().logToOutput("SupaAuthz: tamper checks for " + req.path() + " skipped, "
                        + ownerId.label + "'s " + ready.reason + ".");
                return false;
            }
            HttpRequest base = setHeader(req, "Authorization", ownerId.authorizationHeader());
            OwnerPair ownerRR = new OwnerPair(req, ownerResp, null);
            String ownerBody = ownerResp.bodyToString();

            if (noFilters != null) {
                // No count over a whole table, and no window from the app's paging.
                HttpRequest t = base.withPath(noFilters);
                if (t.hasHeader("Prefer")) t = t.withRemovedHeader("Prefer");
                if (t.hasHeader("Range")) t = t.withRemovedHeader("Range");
                // "Exactly one row" would answer 406 as soon as the filter is gone.
                String accept = t.headerValue("Accept");
                if (accept != null && accept.contains("vnd.pgrst.object")) t = setHeader(t, "Accept", "application/json");
                int limit = Math.max(1, Math.min(FilterTamper.ROW_CAP, SupabaseDetector.pageLimit(noFilters, null)));
                HttpRequestResponse rr = api.http().sendRequest(t);
                List<String> others = new java.util.ArrayList<>();
                for (Identity i : identities.active(host)) if (!i.sub.equals(ownerId.sub)) others.add(i.sub);
                String change = "without the app's filters (" + String.join(", ", FilterTamper.filters(req.path()))
                        + "; first " + limit + (limit == 1 ? " row)" : " rows)");
                recordTamper(req, ownerResp, ownerId, ownerRR, rr, "no filters", change,
                        body -> TamperJudge.noFilters(ownerBody, body, ownerId.sub, others, FilterTamper.eqFilters(req.path()), limit));
            }
            if (selectAll != null) {
                HttpRequestResponse rr = api.http().sendRequest(base.withPath(selectAll));
                recordTamper(req, ownerResp, ownerId, ownerRR, rr, "select=*", "with select=*",
                        body -> TamperJudge.selectAll(ownerBody, body, FilterTamper.selectedColumns(req.path())));
            }
        } catch (Exception e) {
            api.logging().logToError("SupaAuthz tamper check failed: " + e.getMessage());
        }
        return true;
    }

    private void recordTamper(HttpRequest ownerReq, HttpResponse ownerResp, Identity ownerId,
                              OwnerPair ownerRR, HttpRequestResponse tamperedRR,
                              String name, String change,
                              java.util.function.Function<String, TamperJudge.Result> judge) {
        HttpResponse r = tamperedRR.response();
        int sc = r == null ? 0 : r.statusCode();
        TamperJudge.Result res;
        String rejected = r == null ? null : ResponseComparator.tokenRejection(r, false);
        if (rejected == null && r != null) rejected = ResponseComparator.apiKeyRejection(r);
        if (r == null) {
            res = new TamperJudge.Result(Verdict.ERROR, "it got no response.");
        } else if (rejected != null) {
            res = new TamperJudge.Result(Verdict.ERROR, "the token or key was rejected (" + rejected + "), so nothing can be concluded.");
        } else if (sc >= 500 || sc == 429) {
            res = new TamperJudge.Result(Verdict.ERROR, "the server returned " + sc + ", so nothing can be concluded.");
        } else if (sc < 200 || sc >= 300) {
            res = new TamperJudge.Result(Verdict.INFO, "it got " + sc + ", so the loosened query was not answered and nothing was compared.");
        } else {
            res = judge.apply(r.bodyToString());
        }
        // replaySub stays null: this is not a replay as another identity, so it takes no
        // cell in the coverage matrix and the org/role rules do not apply to it.
        onFinding.accept(new Finding(ownerReq.method(), ownerReq.path(), ownerId.who(), "same user, " + name,
                ownerId.label + " [" + ownerId.effectiveRole() + "] → same user", "Tamper: " + name,
                Explainer.tampered(ownerReq.method(), ownerReq.path(), ownerId, ownerResp, change, res.text),
                res.verdict, ownerResp.statusCode(), sc, ownerResp.body().length(), r == null ? 0 : r.body().length(),
                ownerRR.get(), stored(tamperedRR), publicResourceKey(ownerReq), ownerId.sub, null,
                detector.coverageResource(ownerReq), detector.endpointPattern(ownerReq), true));
    }

    /**
     * Who sent a data request, for coverage: the identity's sub, NO_SESSION for
     * the anon key or no Authorization at all, UNKNOWN_SESSION for any other bearer.
     */
    private String sender(HttpRequest req, Identity ownerId) {
        if (ownerId != null) return ownerId.sub;
        String auth = IdentityStore.stripBearer(req.headerValue("Authorization"));
        if (auth == null || auth.isBlank()) return CoverageTracker.NO_SESSION;
        if (auth.equals(identities.anonKey(SupabaseDetector.host(req))) || auth.startsWith(IdentityStore.PUBLISHABLE_PREFIX)) {
            return CoverageTracker.NO_SESSION;
        }
        Jwt jwt = Jwt.parse(auth);
        if (jwt != null && "anon".equals(jwt.role)) return CoverageTracker.NO_SESSION;
        return CoverageTracker.UNKNOWN_SESSION;
    }

    /**
     * Replays a recorded owner request (reads only: GET/HEAD and storage list)
     * as the given identities and/or anon, to fill coverage gaps. Uses the
     * stored owner response as the baseline. Writes and RPC calls are refused:
     * they change data, and the right-click action is the deliberate way to
     * test those.
     */
    public boolean replayForCoverage(HttpRequestResponse ownerRR, String ownerSub, Set<String> targetSubs, boolean anon) {
        if (ownerRR == null || ownerRR.request() == null) return false;
        HttpRequest req = ownerRR.request();
        if (!detector.isReadOnly(req)) return false;
        Identity ownerId = identities.get(ownerSub);
        Set<String> targets = Set.copyOf(targetSubs);
        // The pair comes from a finding, so it is in a temp file already: reuse it as it is.
        pool.submit(() -> runReplays(req, ownerRR.response(), ownerId, true, targets, anon, ownerRR));
        return true;
    }

    /**
     * @param onlySubs replay only as these identities (null = every other active identity)
     * @param withAnon also replay as anon (when anon testing is on and the key is known)
     */
    private void runReplays(HttpRequest req, HttpResponse ownerResp, Identity ownerId, boolean manual,
                            Set<String> onlySubs, boolean withAnon) {
        runReplays(req, ownerResp, ownerId, manual, onlySubs, withAnon, null);
    }

    /** @param storedOwner the owner's pair if it is in a temp file already (a replay of a finding), else null */
    private void runReplays(HttpRequest req, HttpResponse ownerResp, Identity ownerId, boolean manual,
                            Set<String> onlySubs, boolean withAnon, HttpRequestResponse storedOwner) {
        try {
            int ownerStatus = ownerResp != null ? ownerResp.statusCode() : 0;
            int ownerLen = ownerResp != null ? ownerResp.body().length() : 0;
            String endpoint = req.path();

            OwnerPair ownerRR = new OwnerPair(req, ownerResp, storedOwner);

            boolean storageAny = detector.isStorage(req);

            // Tokens and the anon key only ever go to the project they belong to.
            String host = SupabaseDetector.host(req);
            if (!projects.isActive(host)) return;

            // Replay as every other active user identity of this project.
            List<Identity> others = identities.active(host);
            for (Identity other : others) {
                if (ownerId != null && other.sub.equals(ownerId.sub)) continue;
                if (other.accessToken == null) continue;
                if (onlySubs != null && !onlySubs.contains(other.sub)) continue;

                // Expiry guard: an expired token gets a 401, which must not count as SECURE.
                TokenRefresher.Outcome ready = refresher.ensureUsable(other, req.httpService(), settings.autoRefresh);
                if (ready.refreshed) onIdentitiesChanged.run();
                if (!ready.usable) {
                    recordSkipped(req, ownerResp, ownerStatus, ownerLen, endpoint, ownerId, other, ready.reason, ownerRR);
                    continue;
                }

                String token = other.accessToken;
                HttpRequestResponse rr = api.http().sendRequest(setHeader(req, "Authorization", "Bearer " + token));
                String rejection = ResponseComparator.tokenRejection(rr.response(), storageAny);
                String note = null;
                if (rejection != null) {
                    // Rejected although the local clock said it was valid (clock skew,
                    // revoked session, rotated signing key). Refresh once and retry.
                    identities.markAccessTokenRejected(other, token, rejection);
                    TokenRefresher.Outcome retry = refresher.ensureUsable(other, req.httpService(), settings.autoRefresh);
                    if (retry.refreshed) onIdentitiesChanged.run();
                    if (retry.usable && !token.equals(other.accessToken)) {
                        String firstRejection = rejection;
                        rr = api.http().sendRequest(setHeader(req, "Authorization", other.authorizationHeader()));
                        rejection = ResponseComparator.tokenRejection(rr.response(), storageAny);
                        if (rejection != null) {
                            identities.markAccessTokenRejected(other, other.accessToken, rejection);
                            note = "a fresh token was rejected too (first attempt: " + firstRejection + ")";
                        }
                    } else {
                        note = retry.reason;
                    }
                }
                record(req, ownerResp, ownerStatus, ownerLen, endpoint, ownerId,
                        other, rr, false, ownerRR, rejection, note);
            }

            // Replay as anonymous (project anon key only).
            String anonKey = identities.anonKey(host);
            if (withAnon && settings.anonTest && anonKey != null) {
                HttpRequest anonReq = setHeader(req, "apikey", anonKey);
                if (identities.anonKeyIsJwt(host)) {
                    // Legacy keys: supabase-js sends the anon JWT as the bearer too.
                    anonReq = setHeader(anonReq, "Authorization", "Bearer " + anonKey);
                } else {
                    // sb_publishable_ keys are not JWTs and must not be sent as a bearer.
                    if (anonReq.hasHeader("Authorization")) anonReq = anonReq.withRemovedHeader("Authorization");
                }
                HttpRequestResponse rr = api.http().sendRequest(anonReq);
                record(req, ownerResp, ownerStatus, ownerLen, endpoint, ownerId,
                        null, rr, true, ownerRR,
                        ResponseComparator.tokenRejection(rr.response(), storageAny), null);
            }
        } catch (Exception e) {
            api.logging().logToError("SupaAuthz replay failed: " + e.getMessage());
        }
    }

    private void record(HttpRequest ownerReq, HttpResponse ownerResp,
                        int ownerStatus, int ownerLen, String endpoint,
                        Identity ownerId, Identity replayId,
                        HttpRequestResponse replayRR, boolean anon,
                        OwnerPair ownerRR,
                        String tokenRejection, String rejectionNote) {
        HttpResponse replayResp = replayRR.response();
        boolean storage = detector.isStorageObject(ownerReq);
        boolean safe = detector.isReadOnly(ownerReq);
        boolean head = "HEAD".equalsIgnoreCase(ownerReq.method());
        String prefer = ownerReq.headerValue("Prefer");
        boolean exactCount = prefer != null && prefer.toLowerCase(java.util.Locale.ROOT).contains("count=exact");
        ResponseComparator.Outcome detail = tokenRejection != null ? null
                : comparator.judge(ownerResp, replayResp, anon, storage, safe, head, exactCount,
                        // Only a table's id is a row id. An RPC or a storage listing never gets
                        // "none of the owner's rows" as SECURE: page limit 0 means nothing is concluded.
                        FilterTamper.isTableRead(ownerReq.method(), ownerReq.path()) ? SupabaseDetector.pageLimit(ownerReq) : 0,
                        replayId != null ? replayId.sub : null);
        Verdict v = detail == null ? Verdict.ERROR : detail.verdict;
        int replayStatus = replayResp != null ? replayResp.statusCode() : 0;
        int replayLen = replayResp != null ? replayResp.body().length() : 0;

        String ownerWho = ownerId != null ? ownerId.who() : "unknown";
        String replayWho = anon ? "ANON" : replayId != null ? replayId.who() : "unknown";
        String roles = Explainer.roles(ownerId, replayId, anon);
        String comparison = Explainer.comparison(ownerId, replayId, anon);
        String explanation = Explainer.explain(ownerReq.method(), endpoint, ownerId, replayId, anon,
                ownerResp, replayResp, v, storage, safe, tokenRejection, rejectionNote, detail);

        // A signed URL carries its own access grant, so the same bytes for everyone say
        // nothing about RLS: INFO. A public-bucket URL keeps its verdict, because a public
        // bucket holding private files is a finding; the explanation says what it is, and
        // marking the bucket intended public is the tester's call.
        String byDesign = detector.publicByDesign(ownerReq);
        if (byDesign != null && PublicResources.isLeak(v)) {
            if (detector.isSignedUrl(ownerReq)) {
                v = Verdict.INFO;
                explanation = "Expected: this is " + byDesign + ", so whoever has the URL gets the file "
                        + "and this says nothing about RLS. " + explanation;
            } else {
                explanation = "This is " + byDesign + ": the bucket is public, so everyone with the URL gets the file. "
                        + "Fine for avatars and assets, a finding for private documents. Mark the bucket as intended "
                        + "public if it is meant to be. " + explanation;
            }
        }

        onFinding.accept(new Finding(ownerReq.method(), endpoint, ownerWho, replayWho,
                roles, comparison, explanation,
                v, ownerStatus, replayStatus, ownerLen, replayLen, ownerRR.get(), stored(replayRR), publicResourceKey(ownerReq),
                ownerId != null ? ownerId.sub : null, replayId != null ? replayId.sub : null,
                detector.coverageResource(ownerReq), detector.endpointPattern(ownerReq), safe));
    }

    /** The replay was not sent: the identity's token is unusable and could not be refreshed. */
    private void recordSkipped(HttpRequest ownerReq, HttpResponse ownerResp,
                               int ownerStatus, int ownerLen, String endpoint,
                               Identity ownerId, Identity replayId, String reason,
                               OwnerPair ownerRR) {
        // Keep the request that would have been sent, so the editor shows something useful.
        HttpRequest wouldSend = setHeader(ownerReq, "Authorization", replayId.authorizationHeader());
        HttpRequestResponse replayRR = HttpRequestResponse.httpRequestResponse(wouldSend, null);
        onFinding.accept(new Finding(ownerReq.method(), endpoint,
                ownerId != null ? ownerId.who() : "unknown", replayId.who(),
                Explainer.roles(ownerId, replayId, false), Explainer.comparison(ownerId, replayId, false),
                Explainer.skipped(replayId, reason),
                Verdict.SKIPPED, ownerStatus, 0, ownerLen, 0, ownerRR.get(), stored(replayRR), publicResourceKey(ownerReq),
                ownerId != null ? ownerId.sub : null, replayId.sub,
                detector.coverageResource(ownerReq), detector.endpointPattern(ownerReq),
                detector.isReadOnly(ownerReq)));
    }

    // ---- storage --------------------------------------------------------

    /**
     * A finding holds its request/response pairs for as long as it is listed, and
     * there can be thousands of them with bodies of megabytes. Burp's temp-file copy
     * keeps the pair on disk instead of on the heap, and drops the reference to the
     * objects Burp handed to the HTTP handler. Burp deletes the files when it closes.
     *
     * Returns the pair unchanged when the copy fails (the finding matters more than
     * the memory) or when the findings list is full and the finding is dropped anyway.
     */
    private HttpRequestResponse stored(HttpRequestResponse rr) {
        if (rr == null || recordedFindings.getAsInt() >= settings.maxFindings) return rr;
        try {
            HttpRequestResponse copy = rr.copyToTempFile();
            return copy != null ? copy : rr;
        } catch (RuntimeException e) {
            if (tempFileWarned.compareAndSet(false, true)) {
                api.logging().logToError("SupaAuthz: could not move a finding's messages to a temp file ("
                        + e + "); they are kept in memory instead.");
            }
            return rr;
        }
    }

    /**
     * The owner's request and response, shared by every finding of one run. Copied
     * to a temp file once, and only when a finding is recorded: most requests are
     * tested without anything to record when there is nobody to replay them as.
     * Used from one replay thread at a time.
     */
    private final class OwnerPair {
        private final HttpRequest req;
        private final HttpResponse resp;
        private HttpRequestResponse pair;

        OwnerPair(HttpRequest req, HttpResponse resp, HttpRequestResponse alreadyStored) {
            this.req = req;
            this.resp = resp;
            this.pair = alreadyStored;
        }

        HttpRequestResponse get() {
            if (pair == null) pair = stored(HttpRequestResponse.httpRequestResponse(req, resp));
            return pair;
        }
    }

    // ---- helpers --------------------------------------------------------

    /**
     * Resource key used for "intended public" marking. Only reads (GET/HEAD) and
     * RPC calls get one: a table may be meant to be publicly readable, but a
     * write that succeeds as another user is never downgraded.
     */
    private String publicResourceKey(HttpRequest req) {
        if (!detector.isReadOnly(req) && !detector.isRpc(req)) return null;
        return detector.resourceKey(req);
    }

    private boolean fromUser(HttpRequestToBeSent req) {
        return req.toolSource().isFromTool(ToolType.PROXY, ToolType.REPEATER);
    }

    private boolean fromUser(HttpResponseReceived resp) {
        return resp.toolSource().isFromTool(ToolType.PROXY, ToolType.REPEATER);
    }

    /** withUpdatedHeader is not guaranteed to add a missing header, so add it explicitly. */
    private static HttpRequest setHeader(HttpRequest req, String name, String value) {
        return req.hasHeader(name) ? req.withUpdatedHeader(name, value) : req.withAddedHeader(name, value);
    }

    /** Dedup key for the body: two bodies of equal length must not collide. */
    private static String bodyHash(byte[] body) {
        try {
            byte[] d = MessageDigest.getInstance("SHA-256").digest(body);
            return HexFormat.of().formatHex(d, 0, 16);
        } catch (NoSuchAlgorithmException e) {
            return Integer.toHexString(java.util.Arrays.hashCode(body));
        }
    }

    public void shutdown() {
        pool.shutdownNow();
    }

    public void clearSignatures() {
        testedSignatures.clear();
        tamperedPatterns.clear();
    }
}
