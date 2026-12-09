package nl.resync.supaauthz;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.core.ToolSource;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.handler.HttpRequestToBeSent;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.internal.MontoyaObjectFactory;
import burp.api.montoya.internal.ObjectFactoryLocator;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.BooleanSupplier;
import java.util.function.Function;

import static org.junit.Assert.*;

/**
 * Drives the real AuthzEngine the way Burp does: a request and its response
 * are pushed through the HTTP handler, and everything the engine sends out
 * (replays, token refreshes) is captured by a fake "server". No Burp needed:
 * the Montoya interfaces are reflection fakes and the object factory is
 * replaced, so HttpRequestResponse.httpRequestResponse(...) works.
 *
 * These tests pin the rules that keep the tool inside the engagement: which
 * project is acted on, which tokens are learned, and where tokens are sent.
 */
public class EngineFlowTest {

    private static final String T = "target.supabase.co";

    // ---- reflection fakes ----------------------------------------------------------------------

    @SuppressWarnings("unchecked")
    private static <T> T fake(Class<T> c, Map<String, Function<Object[], Object>> m) {
        return (T) Proxy.newProxyInstance(EngineFlowTest.class.getClassLoader(), new Class<?>[]{c}, (p, meth, a) -> {
            Function<Object[], Object> f = m.get(meth.getName());
            if (f != null) return f.apply(a == null ? new Object[0] : a);
            switch (meth.getName()) {
                case "toString": return c.getSimpleName();
                case "hashCode": return System.identityHashCode(p);
                case "equals": return p == a[0];
                default:
            }
            Class<?> r = meth.getReturnType();
            if (r == boolean.class) return false;
            if (r == int.class) return 0;
            if (r == short.class) return (short) 0;
            if (r == long.class) return 0L;
            return null;
        });
    }

    /** How often a body was copied out of Burp (ByteArray.getBytes()). */
    private static final java.util.concurrent.atomic.AtomicInteger BODY_COPIES = new java.util.concurrent.atomic.AtomicInteger();

    private static ByteArray bytes(byte[] b) {
        Map<String, Function<Object[], Object>> m = new HashMap<>();
        m.put("getBytes", a -> { BODY_COPIES.incrementAndGet(); return b.clone(); });
        m.put("length", a -> b.length);
        return fake(ByteArray.class, m);
    }

    private static ToolSource tool(ToolType t) {
        Map<String, Function<Object[], Object>> m = new HashMap<>();
        m.put("toolType", a -> t);
        m.put("isFromTool", a -> {
            for (Object o : (Object[]) a[0]) if (o == t) return true;
            return false;
        });
        return fake(ToolSource.class, m);
    }

    private static HttpService service(String host, int port, boolean secure) {
        Map<String, Function<Object[], Object>> m = new HashMap<>();
        m.put("host", a -> host);
        m.put("port", a -> port);
        m.put("secure", a -> secure);
        return fake(HttpService.class, m);
    }

    /** A mutable request description that can be turned into a Montoya request. */
    private static final class R {
        String method, path, body = "";
        HttpService svc;
        LinkedHashMap<String, String> headers = new LinkedHashMap<>();
        ToolType tool = ToolType.PROXY;
        boolean inScope;

        R copy() {
            R r = new R();
            r.method = method; r.path = path; r.body = body; r.svc = svc; r.tool = tool; r.inScope = inScope;
            r.headers = new LinkedHashMap<>(headers);
            return r;
        }

        R header(String n, String v) { headers.put(n, v); return this; }
        R bearer(String token) { return header("Authorization", "Bearer " + token); }
        R from(ToolType t) { tool = t; return this; }
        R inScope() { inScope = true; return this; }
        R on(String host, int port, boolean secure) { svc = service(host, port, secure); return this; }
        R body(String b) { body = b; return this; }

        String hv(String n) {
            for (Map.Entry<String, String> e : headers.entrySet()) if (e.getKey().equalsIgnoreCase(n)) return e.getValue();
            return null;
        }

        private String key(String n) {
            for (String k : headers.keySet()) if (k.equalsIgnoreCase(n)) return k;
            return n;
        }

        HttpRequestToBeSent req() {
            Map<String, Function<Object[], Object>> m = new HashMap<>();
            m.put("method", a -> method);
            m.put("path", a -> path);
            m.put("url", a -> (svc.secure() ? "https://" : "http://") + svc.host() + ":" + svc.port() + path);
            m.put("headerValue", a -> hv((String) a[0]));
            m.put("hasHeader", a -> hv((String) a[0]) != null);
            m.put("httpService", a -> svc);
            m.put("toolSource", a -> tool(tool));
            m.put("isInScope", a -> inScope);
            m.put("bodyToString", a -> body);
            m.put("body", a -> bytes(body.getBytes(StandardCharsets.UTF_8)));
            m.put("withUpdatedHeader", a -> { R c = copy(); c.headers.remove(c.key((String) a[0])); c.headers.put((String) a[0], (String) a[1]); return c.req(); });
            m.put("withAddedHeader", a -> { R c = copy(); c.headers.put((String) a[0], (String) a[1]); return c.req(); });
            m.put("withRemovedHeader", a -> { R c = copy(); c.headers.remove(c.key((String) a[0])); return c.req(); });
            m.put("withBody", a -> { R c = copy(); c.body = (String) a[0]; return c.req(); });
            m.put("withPath", a -> { R c = copy(); c.path = (String) a[0]; return c.req(); });
            return fake(HttpRequestToBeSent.class, m);
        }
    }

    private static R r(String method, String host, String path) {
        R r = new R();
        r.method = method; r.path = path; r.svc = service(host, 443, true);
        return r.header("apikey", ANON);
    }

    private static HttpResponseReceived resp(int sc, String body, HttpRequest initiating, ToolType t) {
        Map<String, Function<Object[], Object>> m = new HashMap<>();
        m.put("statusCode", a -> (short) sc);
        m.put("bodyToString", a -> body);
        m.put("body", a -> bytes(body.getBytes(StandardCharsets.UTF_8)));
        m.put("initiatingRequest", a -> initiating);
        m.put("toolSource", a -> tool(t));
        m.put("headerValue", a -> null);
        return fake(HttpResponseReceived.class, m);
    }

    private static HttpResponse plain(int sc, String body) {
        return resp(sc, body, null, ToolType.EXTENSIONS);
    }

    /** Pairs that came out of copyToTempFile(), and how often it was called. */
    private static final Set<HttpRequestResponse> TEMP = Collections.newSetFromMap(new java.util.IdentityHashMap<>());
    private static final java.util.concurrent.atomic.AtomicInteger TEMP_COPIES = new java.util.concurrent.atomic.AtomicInteger();
    private static volatile boolean tempFilesBroken;

    private static HttpRequestResponse rr(HttpRequest q, HttpResponse s) {
        Map<String, Function<Object[], Object>> m = new HashMap<>();
        m.put("request", a -> q);
        m.put("response", a -> s);
        m.put("copyToTempFile", a -> {
            if (tempFilesBroken) throw new IllegalStateException("no temp dir");
            TEMP_COPIES.incrementAndGet();
            HttpRequestResponse copy = rr(q, s);
            synchronized (TEMP) { TEMP.add(copy); }
            return copy;
        });
        return fake(HttpRequestResponse.class, m);
    }

    private static boolean inTempFile(HttpRequestResponse rr) {
        synchronized (TEMP) { return TEMP.contains(rr); }
    }

    // ---- JWTs ------------------------------------------------------------------------------------

    private static String b64(String s) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(s.getBytes(StandardCharsets.UTF_8));
    }

    private static String jwt(String payload) {
        return b64("{\"alg\":\"HS256\",\"typ\":\"JWT\"}") + "." + b64(payload) + ".sig";
    }

    private static String user(String sub, long exp, String extra) {
        return jwt("{\"sub\":\"" + sub + "\",\"email\":\"" + sub + "@example.com\",\"role\":\"authenticated\",\"exp\":" + exp
                + (extra == null ? "" : "," + extra) + "}");
    }

    private static String session(String accessToken, String refreshToken) {
        return "{\"access_token\":\"" + accessToken + "\",\"refresh_token\":\"" + refreshToken + "\",\"user\":{}}";
    }

    private static final String ANON = jwt("{\"role\":\"anon\",\"iss\":\"supabase\",\"exp\":9999999999}");
    private static final long NOW = System.currentTimeMillis() / 1000;

    // ---- engine wiring ---------------------------------------------------------------------------

    /** One request the engine sent out by itself. */
    private static final class Sent {
        final String target, method, path, authorization, apikey, body;
        Sent(HttpRequest q) {
            target = q.httpService().host() + ":" + q.httpService().port();
            method = q.method();
            path = q.path();
            authorization = q.headerValue("Authorization");
            apikey = q.headerValue("apikey");
            body = q.bodyToString();
        }
        boolean carries(String secret) {
            return (authorization != null && authorization.contains(secret)) || (body != null && body.contains(secret))
                    || (apikey != null && apikey.contains(secret));
        }
    }

    private final List<Sent> sent = Collections.synchronizedList(new ArrayList<>());
    private final List<Finding> findings = Collections.synchronizedList(new ArrayList<>());
    private final List<String> logged = Collections.synchronizedList(new ArrayList<>());
    private volatile Function<HttpRequest, HttpResponse> server = q -> plain(200, "[]");

    private AuthzEngine engine;
    private IdentityStore ids;
    private Projects projects;
    private SupabaseDetector det;
    private CoverageTracker coverage;

    @Before
    public void setUp() {
        synchronized (TEMP) { TEMP.clear(); }
        TEMP_COPIES.set(0);
        tempFilesBroken = false;
        Map<String, Function<Object[], Object>> fm = new HashMap<>();
        fm.put("httpRequestResponse", a -> rr((HttpRequest) a[0], (HttpResponse) a[1]));
        // RequestToBeSentAction.continueWith(request): keep the request so tests can see what goes out.
        fm.put("requestResult", a -> {
            Map<String, Function<Object[], Object>> m = new HashMap<>();
            m.put("request", x -> a[0]);
            return fake(burp.api.montoya.http.handler.RequestToBeSentAction.class, m);
        });
        fm.put("httpRequest", a -> {
            // HttpRequest.httpRequest(service, rawRequest): what TokenRefresher builds.
            String raw = (String) a[1];
            String[] lines = raw.split("\r\n");
            String[] first = lines[0].split(" ");
            R x = new R();
            x.method = first[0]; x.path = first[1]; x.svc = (HttpService) a[0]; x.tool = ToolType.EXTENSIONS;
            for (int i = 1; i < lines.length && !lines[i].isEmpty(); i++) {
                int c = lines[i].indexOf(':');
                x.headers.put(lines[i].substring(0, c), lines[i].substring(c + 1).trim());
            }
            x.body = raw.substring(raw.indexOf("\r\n\r\n") + 4);
            return x.req();
        });
        ObjectFactoryLocator.FACTORY = fake(MontoyaObjectFactory.class, fm);

        Map<String, Function<Object[], Object>> httpm = new HashMap<>();
        httpm.put("sendRequest", a -> {
            HttpRequest q = (HttpRequest) a[0];
            sent.add(new Sent(q));
            return rr(q, server.apply(q));
        });
        Object http = fake(burp.api.montoya.http.Http.class, httpm);
        Map<String, Function<Object[], Object>> logm = new HashMap<>();
        logm.put("logToOutput", a -> { logged.add(String.valueOf(a[0])); return null; });
        Object logging = fake(burp.api.montoya.logging.Logging.class, logm);
        Map<String, Function<Object[], Object>> apim = new HashMap<>();
        apim.put("logging", a -> logging);
        apim.put("http", a -> http);

        ids = new IdentityStore();
        det = new SupabaseDetector();
        projects = new Projects();
        coverage = new CoverageTracker();
        engine = new AuthzEngine(fake(MontoyaApi.class, apim), ids, det, projects, coverage, findings::add, () -> { });
        engine.settings.tamperTest = false; // has its own tests below
    }

    @After
    public void tearDown() {
        engine.shutdown();
    }

    /** Pushes one request and its response through the handler, like Burp does. */
    private HttpRequestToBeSent flow(R r, int sc, String body) {
        HttpRequestToBeSent req = r.req();
        engine.handleHttpRequestToBeSent(req);
        engine.handleHttpResponseReceived(resp(sc, body, req, r.tool));
        return req;
    }

    private void login(String host, String sub, String refreshToken) {
        flow(r("POST", host, "/auth/v1/token?grant_type=password").bearer(ANON),
                200, session(user(sub, NOW + 3600, null), refreshToken));
    }

    private static void await(BooleanSupplier done) throws InterruptedException {
        long end = System.currentTimeMillis() + 3000;
        while (!done.getAsBoolean() && System.currentTimeMillis() < end) Thread.sleep(10);
        assertTrue("timed out waiting for the replay pool", done.getAsBoolean());
    }

    /** Gives the replay pool time to send something it should not send. */
    private static void settle() throws InterruptedException {
        Thread.sleep(250);
    }

    private Finding finding(String replayedAs) {
        synchronized (findings) {
            for (Finding f : findings) if (f.replayedAs.startsWith(replayedAs)) return f;
        }
        return null;
    }

    // ---- activation and learning -----------------------------------------------------------------

    @Test public void firstLoginActivatesTheProjectAndKeepsItsRefreshToken() {
        login(T, "A", "rtA1");

        assertEquals(List.of(T), projects.active());
        Identity a = ids.get("A");
        assertNotNull("the login response must create the identity", a);
        assertEquals("rtA1", a.refreshToken);
        assertEquals(T, a.host);
        assertEquals(ANON, ids.anonKey(T));
    }

    @Test public void aVerifiedDataRequestActivatesTheProjectToo() {
        flow(r("GET", T, "/rest/v1/notes").bearer(user("A", NOW + 3600, null)), 200, "[]");
        assertTrue(projects.isActive(T));
        assertNotNull(ids.get("A"));
    }

    @Test public void aRequestWithoutAUserSessionActivatesNothing() {
        flow(r("GET", T, "/rest/v1/countries").bearer(ANON), 200, "[{\"id\":1}]");
        assertFalse(projects.isActive(T));
        assertEquals(List.of(T), projects.ignored());
        assertNull(ids.anonKey(T));
    }

    @Test public void aSecondSupabaseProjectIsIgnoredCompletely() throws Exception {
        login(T, "A", "rtA");
        login(T, "B", "rtB");
        String other = "thirdparty.supabase.co";

        login(other, "X", "rtX");
        flow(r("GET", other, "/rest/v1/secrets").bearer(user("X", NOW + 3600, null)), 200, "[{\"id\":1}]");
        settle();

        assertFalse(projects.isActive(other));
        assertNull("nothing is learned from an ignored project", ids.get("X"));
        assertNull(ids.anonKey(other));
        assertTrue("nothing is sent to an ignored project", sent.isEmpty());
        assertTrue(findings.isEmpty());
    }

    @Test public void aProjectInBurpScopeIsActiveFromItsFirstRequest() {
        flow(r("GET", T, "/rest/v1/countries").bearer(ANON).inScope(), 200, "[]");
        assertTrue(projects.isActive(T));
        assertEquals(ANON, ids.anonKey(T));
    }

    @Test public void aSelfHostedHostAddedByHandIsActiveOnItsRealPort() {
        det.extraHosts.add("10.0.0.5");
        flow(r("GET", "10.0.0.5", "/rest/v1/countries").on("10.0.0.5", 8000, false).bearer(ANON), 200, "[]");
        assertEquals(List.of("10.0.0.5:8000"), projects.active());
    }

    @Test public void repeaterNeverActivatesAProjectOrCreatesAnIdentity() {
        flow(r("GET", T, "/rest/v1/notes").bearer(user("A", NOW + 3600, null)).from(ToolType.REPEATER), 200, "[]");
        assertFalse(projects.isActive(T));
        assertNull(ids.get("A"));
    }

    // ---- forged tokens ---------------------------------------------------------------------------

    private String forgedFor(String sub) {
        return user(sub, NOW + 10 * 365 * 86400L, "\"app_metadata\":{\"role\":\"superadmin\"}");
    }

    @Test public void aTamperedJwtFromRepeaterNeverReplacesTheRealToken() {
        login(T, "A", "rtA");
        String real = ids.get("A").accessToken;

        // PostgREST would answer 401, but even an accepting answer must not matter for Repeater.
        flow(r("GET", T, "/rest/v1/notes").bearer(forgedFor("A")).from(ToolType.REPEATER), 401,
                "{\"code\":\"PGRST301\",\"message\":\"JWSError JWSInvalidSignature\"}");
        flow(r("GET", T, "/rest/v1/notes").bearer(forgedFor("A")).from(ToolType.REPEATER), 200, "[]");

        Identity a = ids.get("A");
        assertEquals(real, a.accessToken);
        assertNull(a.appRole);
        assertEquals("rtA", a.refreshToken);
        assertEquals(1, ids.all().size());
    }

    @Test public void aForgedJwtOnAnEndpointThatIgnoresTheBearerIsNotAdopted() {
        login(T, "A", "rtA");
        String real = ids.get("A").accessToken;

        // /auth/v1/settings answers 200 whatever the bearer says; so does a public-bucket URL.
        flow(r("GET", T, "/auth/v1/settings").bearer(forgedFor("A")), 200, "{\"external\":{}}");
        flow(r("GET", T, "/storage/v1/object/public/avatars/a.png").bearer(forgedFor("A")), 200, "png");
        flow(r("POST", T, "/functions/v1/hello").bearer(forgedFor("A")), 200, "{}");

        assertEquals(real, ids.get("A").accessToken);
        assertNull(ids.get("A").appRole);
    }

    @Test public void aProxyRequestThatFailedTeachesNothing() {
        login(T, "A", "rtA");
        flow(r("GET", T, "/rest/v1/notes").bearer(user("ghost", NOW + 3600, null)), 401,
                "{\"code\":\"PGRST301\",\"message\":\"JWSError\"}");
        assertNull(ids.get("ghost"));
    }

    @Test public void aRejectedTokenThatTheServerAcceptsLaterIsUsableAgain() {
        login(T, "A", "rtA");
        Identity a = ids.get("A");
        String token = a.accessToken;
        ids.markAccessTokenRejected(a, token, "401: PGRST303");

        flow(r("GET", T, "/rest/v1/notes").bearer(token), 200, "[{\"id\":1}]");

        assertFalse(a.currentTokenRejected());
    }

    // ---- replays stay inside the project ---------------------------------------------------------

    @Test public void aReadIsReplayedAsTheOtherIdentityAndAsAnonOnTheSameProject() throws Exception {
        login(T, "A", "rtA");
        login(T, "B", "rtB");
        String tokenA = ids.get("A").accessToken, tokenB = ids.get("B").accessToken;
        String rows = "[{\"id\":7,\"owner\":\"A\"}]";
        // No RLS: everyone gets A's row.
        server = q -> plain(200, rows);

        flow(r("GET", T, "/rest/v1/notes?id=eq.7").bearer(tokenA), 200, rows);
        await(() -> findings.size() == 2);

        assertEquals(2, sent.size());
        for (Sent s : sent) {
            assertEquals(T + ":443", s.target);
            assertFalse("the owner's own token is not replayed", s.carries(tokenA));
        }
        assertTrue(sent.stream().anyMatch(s -> ("Bearer " + tokenB).equals(s.authorization)));
        assertTrue(sent.stream().anyMatch(s -> ("Bearer " + ANON).equals(s.authorization)));
        assertEquals(Verdict.VULNERABLE, finding("Identity 2").verdict);
        assertEquals(Verdict.CRITICAL, finding("ANON").verdict);
    }

    @Test public void rowsFilteredByRlsAreSecure() throws Exception {
        login(T, "A", "rtA");
        login(T, "B", "rtB");
        server = q -> plain(200, "[]");

        flow(r("GET", T, "/rest/v1/notes?id=eq.7").bearer(ids.get("A").accessToken), 200, "[{\"id\":7}]");
        await(() -> findings.size() == 2);

        assertEquals(Verdict.SECURE, finding("Identity 2").verdict);
        assertEquals(Verdict.SECURE, finding("ANON").verdict);
    }

    @Test public void aRateLimitedReplayIsAnErrorNotSecure() throws Exception {
        login(T, "A", "rtA");
        login(T, "B", "rtB");
        server = q -> plain(429, "{\"message\":\"Too Many Requests\"}");

        flow(r("GET", T, "/rest/v1/notes?id=eq.7").bearer(ids.get("A").accessToken), 200, "[{\"id\":7}]");
        await(() -> findings.size() == 2);

        assertEquals(Verdict.ERROR, finding("Identity 2").verdict);
        assertEquals(Verdict.ERROR, finding("ANON").verdict);
    }

    @Test public void aWriteIsNotReplayedByItself() throws Exception {
        login(T, "A", "rtA");
        login(T, "B", "rtB");
        flow(r("PATCH", T, "/rest/v1/notes?id=eq.7").bearer(ids.get("A").accessToken).body("{\"t\":1}"), 204, "");
        flow(r("POST", T, "/functions/v1/send-report").bearer(ids.get("A").accessToken), 200, "{}");
        flow(r("GET", T, "/functions/v1/send-report").bearer(ids.get("A").accessToken), 200, "{}");
        settle();
        assertTrue(sent.isEmpty());
    }

    @Test public void theSameUserIdOnASecondProjectNeverMovesTheSessionThere() throws Exception {
        String prod = "prod.supabase.co", staging = "staging.supabase.co"; // staging restored from prod
        projects.setActive(prod, true);
        projects.setActive(staging, true);
        login(prod, "U", "PROD_RT");
        String prodToken = ids.get("U").accessToken;

        // The staging app sends its own (later) token for the same sub, then another user browses.
        flow(r("GET", staging, "/rest/v1/notes").bearer(user("U", NOW + 3700, null)), 200, "[]");
        login(staging, "V", "STG_RT_V");
        server = q -> q.path().startsWith("/auth/v1/token") ? plain(400, "{\"error_code\":\"refresh_token_not_found\"}")
                : plain(401, "{\"code\":\"PGRST301\",\"message\":\"JWT expired\"}");
        flow(r("GET", staging, "/rest/v1/notes?id=eq.7").bearer(ids.get("V").accessToken), 200, "[{\"id\":7}]");
        await(() -> !findings.isEmpty());
        settle();

        Identity u = ids.get("U");
        assertEquals(prod, u.host);
        assertEquals(prodToken, u.accessToken);
        assertEquals("PROD_RT", u.refreshToken);
        for (Sent s : sent) {
            assertFalse("prod's refresh token must never reach staging", s.carries("PROD_RT"));
            assertFalse("prod's access token must never reach staging", s.carries(prodToken));
        }
    }

    @Test public void twoProjectsOnOneHostDoNotShareIdentitiesOrAnonKeys() throws Exception {
        det.extraHosts.add("10.0.0.5");
        flow(r("POST", "10.0.0.5", "/auth/v1/token?grant_type=password").on("10.0.0.5", 8000, false),
                200, session(user("A", NOW + 3600, null), "rtA"));
        flow(r("POST", "10.0.0.5", "/auth/v1/token?grant_type=password").on("10.0.0.5", 9000, false),
                200, session(user("B", NOW + 3600, null), "rtB"));
        String tokenA = ids.get("A").accessToken;

        flow(r("GET", "10.0.0.5", "/rest/v1/b_table").on("10.0.0.5", 9000, false).bearer(ids.get("B").accessToken),
                200, "[{\"x\":1}]");
        await(() -> !findings.isEmpty());
        settle();

        assertEquals("10.0.0.5:8000", ids.get("A").host);
        assertEquals("10.0.0.5:9000", ids.get("B").host);
        for (Sent s : sent) {
            assertEquals("10.0.0.5:9000", s.target);
            assertFalse("A belongs to the project on port 8000", s.carries(tokenA));
            assertFalse(s.carries("rtA"));
        }
    }

    @Test public void aDeactivatedProjectIsNoLongerReplayedAgainst() throws Exception {
        login(T, "A", "rtA");
        login(T, "B", "rtB");
        projects.setActive(T, false);

        flow(r("GET", T, "/rest/v1/notes?id=eq.7").bearer(ids.get("A").accessToken), 200, "[{\"id\":7}]");
        assertNotNull(engine.testManually(rr(r("GET", T, "/rest/v1/notes").bearer(ids.get("A").accessToken).req(), plain(200, "[]"))));
        settle();

        assertTrue(sent.isEmpty());
    }

    // ---- right-click -----------------------------------------------------------------------------

    @Test public void rightClickIsRefusedForAnythingButAnActiveProject() throws Exception {
        login(T, "A", "rtA");
        login(T, "B", "rtB");

        String notSupabase = engine.testManually(rr(r("GET", "bank.example.com", "/api/accounts").req(), plain(200, "[]")));
        String ignored = engine.testManually(rr(r("GET", "thirdparty.supabase.co", "/rest/v1/t").req(), plain(200, "[]")));
        settle();

        assertNotNull(notSupabase);
        assertNotNull(ignored);
        assertTrue("no token may leave for a host that is not an active project", sent.isEmpty());
    }

    @Test public void rightClickTestsAWriteOnTheActiveProject() throws Exception {
        login(T, "A", "rtA");
        login(T, "B", "rtB");
        server = q -> plain(403, "{\"code\":\"42501\",\"message\":\"new row violates row-level security policy\"}");

        String blocker = engine.testManually(rr(
                r("PATCH", T, "/rest/v1/notes?id=eq.7").bearer(ids.get("A").accessToken).body("{\"t\":1}").req(), plain(204, "")));
        await(() -> findings.size() == 2);

        assertNull(blocker);
        assertEquals(Verdict.SECURE, finding("Identity 2").verdict);
    }

    // ---- coverage and gap replays ----------------------------------------------------------------

    @Test public void edgeFunctionsAreRecordedButCanNeverBeReplayedAsAGapRead() {
        login(T, "A", "rtA");
        flow(r("GET", T, "/functions/v1/send-report?id=1").bearer(ids.get("A").accessToken), 200, "{}");

        assertTrue(coverage.snapshot().stream().anyMatch(o -> o.resource.equals("function:send-report")
                && o.notTested.containsKey(CoverageTracker.R_FUNCTION)));
        assertFalse(engine.replayForCoverage(
                rr(r("GET", T, "/functions/v1/send-report?id=1").req(), plain(200, "{}")), "A", Set.of("B"), true));
    }

    // ---- Only in Burp scope ----------------------------------------------------------------------

    @Test public void scopeOnlyStopsTestingButNotSessionUpkeep() throws Exception {
        login(T, "A", "rtA");
        login(T, "B", "rtB");
        engine.settings.scopeOnly = true;

        // Out of scope: not tested, but a refresh by the browser is still learned.
        flow(r("GET", T, "/rest/v1/notes?id=eq.7").bearer(ids.get("A").accessToken), 200, "[{\"id\":7}]");
        flow(r("POST", T, "/auth/v1/token?grant_type=refresh_token").bearer(ANON).body("{\"refresh_token\":\"rtA\"}"),
                200, session(user("A", NOW + 7200, null), "rtA2"));
        settle();
        assertTrue(sent.isEmpty());
        assertEquals("rtA2", ids.get("A").refreshToken);

        // In scope: tested.
        flow(r("GET", T, "/rest/v1/notes?id=eq.8").bearer(ids.get("A").accessToken).inScope(), 200, "[{\"id\":8}]");
        await(() -> findings.size() == 2);
    }

    @Test public void theBrowserGetsTheCurrentRefreshTokenAlsoOutsideScope() {
        login(T, "A", "rtA");
        Identity a = ids.get("A");
        a.spentByExtension.add("rtA");           // SupaAuthz refreshed this session itself...
        a.refreshToken = "rtA2";                 // ...and holds the new token
        engine.settings.scopeOnly = true;

        HttpRequestToBeSent browser = r("POST", T, "/auth/v1/token?grant_type=refresh_token").bearer(ANON)
                .body("{\"refresh_token\":\"rtA\"}").req();
        HttpRequest forwarded = engine.handleHttpRequestToBeSent(browser).request();

        assertEquals("{\"refresh_token\":\"rtA2\"}", forwarded.bodyToString());
    }

    // ---- row by row and tampering ----------------------------------------------------------------

    @Test public void oneOfTheOwnersRowsInAnotherUsersResponseIsALeak() throws Exception {
        login(T, "A", "rtA");
        login(T, "B", "rtB");
        // B gets its own row plus one of A's.
        server = q -> plain(200, "[{\"id\":50,\"t\":\"b\"},{\"id\":2,\"t\":\"a2\"}]");

        flow(r("GET", T, "/rest/v1/notes?select=*").bearer(ids.get("A").accessToken), 200,
                "[{\"id\":1,\"t\":\"a1\"},{\"id\":2,\"t\":\"a2\"}]");
        await(() -> findings.size() == 2);

        Finding f = finding("Identity 2");
        assertEquals(Verdict.VULNERABLE, f.verdict);
        assertTrue(f.explanation, f.explanation.contains("1 of the owner's 2 rows unchanged"));
    }

    @Test public void anotherUsersOwnRowsAreSecureNotReview() throws Exception {
        login(T, "A", "rtA");
        login(T, "B", "rtB");
        engine.settings.anonTest = false;
        server = q -> plain(200, "[{\"id\":50,\"t\":\"b\"}]");

        flow(r("GET", T, "/rest/v1/notes?select=*").bearer(ids.get("A").accessToken), 200, "[{\"id\":1,\"t\":\"a1\"}]");
        await(() -> findings.size() == 1);

        assertEquals(Verdict.SECURE, finding("Identity 2").verdict);
    }

    @Test public void aFullPageOfOtherRowsProvesNothing() throws Exception {
        login(T, "A", "rtA");
        login(T, "B", "rtB");
        engine.settings.anonTest = false;
        server = q -> plain(200, "[{\"id\":50},{\"id\":51}]");

        flow(r("GET", T, "/rest/v1/notes?limit=2").bearer(ids.get("A").accessToken), 200, "[{\"id\":1},{\"id\":2}]");
        await(() -> findings.size() == 1);

        assertEquals(Verdict.REVIEW, finding("Identity 2").verdict);
    }

    @Test public void aTableReadIsSentAgainWithoutFiltersAndWithSelectAll() throws Exception {
        login(T, "A", "rtA");
        engine.settings.tamperTest = true;
        engine.settings.anonTest = false;
        String tokenA = ids.get("A").accessToken;
        server = q -> q.path().contains("eq.A")
                ? plain(200, "[{\"id\":1,\"user_id\":\"A\",\"email\":\"a@x\"}]")           // select=*
                : plain(200, "[{\"id\":1,\"user_id\":\"A\"},{\"id\":2,\"user_id\":\"Z\"}]"); // no filters

        flow(r("GET", T, "/rest/v1/notes?select=id,user_id&user_id=eq.A&offset=5").bearer(tokenA)
                .header("Prefer", "count=exact"), 200, "[{\"id\":1,\"user_id\":\"A\"}]");
        await(() -> findings.size() == 2);

        assertEquals(2, sent.size());
        Sent noFilters = sent.get(0), selectAll = sent.get(1);
        assertEquals("/rest/v1/notes?select=id,user_id&limit=100", noFilters.path);
        assertEquals("/rest/v1/notes?select=*&user_id=eq.A&offset=5", selectAll.path);
        for (Sent s : sent) {
            assertEquals("GET", s.method);
            assertEquals(T + ":443", s.target);
            assertEquals("the same user, never another identity", "Bearer " + tokenA, s.authorization);
        }

        Finding f = finding("same user, no filters");
        assertEquals(Verdict.VULNERABLE, f.verdict);
        assertNull("not a replay as another identity", f.replayKey());
        assertEquals("table:notes", f.resource);
        assertTrue(f.explanation, f.explanation.contains("user_id=eq.A"));
        assertEquals(Verdict.REVIEW, finding("same user, select=*").verdict);
    }

    @Test public void tamperingRunsOncePerPatternNotPerValue() throws Exception {
        login(T, "A", "rtA");
        engine.settings.tamperTest = true;
        engine.settings.anonTest = false;
        server = q -> plain(200, "[]");
        String tokenA = ids.get("A").accessToken;

        flow(r("GET", T, "/rest/v1/notes?id=eq.1").bearer(tokenA), 200, "[{\"id\":1}]");
        await(() -> findings.size() == 1);
        flow(r("GET", T, "/rest/v1/notes?id=eq.2").bearer(tokenA), 200, "[{\"id\":2}]");
        settle();

        assertEquals(1, sent.size());
    }

    @Test public void nothingIsTamperedWhenThereIsNothingToLoosen() throws Exception {
        login(T, "A", "rtA");
        engine.settings.tamperTest = true;
        engine.settings.anonTest = false;
        String tokenA = ids.get("A").accessToken;

        flow(r("GET", T, "/rest/v1/notes?select=*&order=id").bearer(tokenA), 200, "[{\"id\":1}]");
        flow(r("GET", T, "/rest/v1/rpc/stats?x=eq.1").bearer(tokenA), 200, "[{\"id\":1}]");
        flow(r("GET", T, "/storage/v1/object/authenticated/b/f.txt?x=eq.1").bearer(tokenA), 200, "hello");
        settle();

        assertEquals(0, sent.size());
    }

    @Test public void aWriteIsNeverTampered() throws Exception {
        login(T, "A", "rtA");
        engine.settings.tamperTest = true;
        engine.settings.testMutations = true;
        engine.settings.anonTest = false;

        flow(r("PATCH", T, "/rest/v1/notes?id=eq.1").bearer(ids.get("A").accessToken).body("{\"t\":1}"), 200, "[{\"id\":1}]");
        settle();

        assertEquals(0, sent.size());
    }

    @Test public void tamperingStaysOffAnInactiveProject() throws Exception {
        login(T, "A", "rtA");
        engine.settings.tamperTest = true;
        String tokenA = ids.get("A").accessToken;
        projects.setActive(T, false);

        flow(r("GET", T, "/rest/v1/notes?id=eq.1").bearer(tokenA), 200, "[{\"id\":1}]");
        settle();

        assertEquals(0, sent.size());
    }

    // ---- review fixes ----------------------------------------------------------------------------

    @Test public void anRpcOrStorageListingNeverGetsSecureFromOtherRows() throws Exception {
        login(T, "A", "rtA");
        login(T, "B", "rtB");
        engine.settings.anonTest = false;
        server = q -> plain(200, "[{\"id\":50,\"n\":\"b\"}]");

        flow(r("GET", T, "/rest/v1/rpc/my_things").bearer(ids.get("A").accessToken), 200, "[{\"id\":1,\"n\":\"a\"}]");
        await(() -> findings.size() == 1);

        assertEquals(Verdict.REVIEW, finding("Identity 2").verdict);
    }

    @Test public void rightClickDoesNotTamperWhenTheSettingIsOff() throws Exception {
        login(T, "A", "rtA");
        engine.settings.anonTest = false;
        HttpRequestToBeSent q = r("GET", T, "/rest/v1/notes?id=eq.1").bearer(ids.get("A").accessToken).req();

        assertNull(engine.testManually(rr(q, plain(200, "[{\"id\":1}]"))));
        settle();
        assertEquals(0, sent.size());

        engine.settings.tamperTest = true;
        assertNull(engine.testManually(rr(q, plain(200, "[{\"id\":1}]"))));
        await(() -> sent.size() == 1);
    }

    @Test public void anUntickedIdentityIsNotTamperedAs() throws Exception {
        login(T, "A", "rtA");
        engine.settings.tamperTest = true;
        engine.settings.anonTest = false;
        ids.get("A").active = false;

        flow(r("GET", T, "/rest/v1/notes?id=eq.1").bearer(ids.get("A").accessToken), 200, "[{\"id\":1}]");
        settle();

        assertEquals(0, sent.size());
    }

    @Test public void theNoFiltersRequestAsksForAListNotOneObject() throws Exception {
        login(T, "A", "rtA");
        engine.settings.tamperTest = true;
        engine.settings.anonTest = false;
        List<String> accepts = Collections.synchronizedList(new ArrayList<>());
        server = q -> { accepts.add(q.headerValue("Accept")); return plain(200, "[]"); };

        flow(r("GET", T, "/rest/v1/notes?id=eq.1&apikey=k").bearer(ids.get("A").accessToken)
                .header("Accept", "application/vnd.pgrst.object+json"), 200, "{\"id\":1}");
        await(() -> sent.size() == 1);

        assertEquals("application/json", accepts.get(0));
        assertEquals("/rest/v1/notes?apikey=k&limit=100", sent.get(0).path);
    }

    // ---- findings are kept in temp files, not in memory ------------------------------------------

    private void leakToEveryone() throws Exception {
        login(T, "A", "rtA");
        login(T, "B", "rtB");
        String rows = "[{\"id\":7,\"owner\":\"A\"}]";
        server = q -> plain(200, rows);
        flow(r("GET", T, "/rest/v1/notes?id=eq.7").bearer(ids.get("A").accessToken), 200, rows);
        await(() -> findings.size() == 2);
    }

    @Test public void aFindingKeepsItsMessagesInTempFiles() throws Exception {
        leakToEveryone();

        Finding asB = finding("Identity 2"), asAnon = finding("ANON");
        assertTrue(inTempFile(asB.ownerRR));
        assertTrue(inTempFile(asB.replayRR));
        assertTrue(inTempFile(asAnon.replayRR));
        assertSame("the owner's pair is stored once and shared", asB.ownerRR, asAnon.ownerRR);
        assertEquals("one copy for the owner, one per replay", 3, TEMP_COPIES.get());
        assertEquals("/rest/v1/notes?id=eq.7", asB.ownerRR.request().path());
    }

    @Test public void nothingIsCopiedWhenThereIsNothingToRecord() throws Exception {
        login(T, "A", "rtA");
        engine.settings.anonTest = false;

        flow(r("GET", T, "/rest/v1/notes?id=eq.7").bearer(ids.get("A").accessToken), 200, "[{\"id\":7}]");
        settle();

        assertTrue(findings.isEmpty());
        assertEquals(0, TEMP_COPIES.get());
    }

    @Test public void aFailingTempFileKeepsTheFindingInMemory() throws Exception {
        tempFilesBroken = true;
        leakToEveryone();

        Finding asB = finding("Identity 2");
        assertEquals(Verdict.VULNERABLE, asB.verdict);
        assertNotNull(asB.ownerRR.request());
        assertNotNull(asB.replayRR.response());
        assertFalse(inTempFile(asB.ownerRR));
    }

    @Test public void pastTheFindingsLimitNothingIsWrittenToDisk() throws Exception {
        engine.recordedFindings = () -> engine.settings.maxFindings;
        leakToEveryone();

        assertEquals(0, TEMP_COPIES.get());
    }

    @Test public void aGapReplayReusesTheStoredOwnerPair() throws Exception {
        leakToEveryone();
        HttpRequestResponse owner = finding("Identity 2").ownerRR;
        int before = TEMP_COPIES.get();

        assertTrue(engine.replayForCoverage(owner, "A", Set.of("B"), false));
        await(() -> findings.size() == 3);

        assertSame(owner, findings.get(2).ownerRR);
        assertEquals("only the new replay is copied", before + 1, TEMP_COPIES.get());
    }

    // ---- BApp Store review: large bodies and the right-click menu --------------------------------

    @Test public void aLargeBodyIsNotAutoTestedAndNotEvenCopied() throws Exception {
        login(T, "A", "rtA");
        login(T, "B", "rtB");
        engine.settings.testMutations = true;
        engine.settings.maxAutoTestBodyBytes = 16;
        BODY_COPIES.set(0);

        flow(r("POST", T, "/storage/v1/object/avatars/a.png").bearer(ids.get("A").accessToken).body("x".repeat(17)), 200, "{}");
        settle();

        assertTrue(sent.isEmpty());
        assertEquals("the body is only measured on Burp's HTTP thread", 0, BODY_COPIES.get());
        assertTrue(coverage.snapshot().stream().anyMatch(o -> o.notTested.containsKey(CoverageTracker.R_LARGE_BODY)));
    }

    @Test public void aBodyAtTheLimitIsStillAutoTested() throws Exception {
        login(T, "A", "rtA");
        login(T, "B", "rtB");
        engine.settings.testMutations = true;
        engine.settings.anonTest = false;
        engine.settings.maxAutoTestBodyBytes = 16;

        flow(r("POST", T, "/rest/v1/notes").bearer(ids.get("A").accessToken).body("x".repeat(16)), 200, "[{\"id\":1}]");
        await(() -> sent.size() == 1);
    }

    @Test public void rightClickHasNoBodyLimit() throws Exception {
        login(T, "A", "rtA");
        login(T, "B", "rtB");
        engine.settings.anonTest = false;
        engine.settings.maxAutoTestBodyBytes = 16;
        HttpRequestToBeSent q = r("POST", T, "/storage/v1/object/avatars/a.png").bearer(ids.get("A").accessToken).body("x".repeat(500)).req();

        assertNull(engine.testManually(rr(q, plain(200, "{}"))));
        await(() -> sent.size() == 1);
    }

    @Test public void bodiesThatOnlyDifferFarInAreBothTested() throws Exception {
        // Why the dedup key hashes the whole body and not a prefix: the second call is another test.
        login(T, "A", "rtA");
        login(T, "B", "rtB");
        engine.settings.autoTestRpc = true;
        engine.settings.anonTest = false;
        String shared = "{\"filter\":\"" + "a".repeat(600) + "\",\"id\":";

        flow(r("POST", T, "/rest/v1/rpc/get_invoice").bearer(ids.get("A").accessToken).body(shared + "1}"), 200, "[{\"id\":1}]");
        flow(r("POST", T, "/rest/v1/rpc/get_invoice").bearer(ids.get("A").accessToken).body(shared + "2}"), 200, "[{\"id\":2}]");
        await(() -> sent.size() == 2);
        // ... and the same call again is not.
        flow(r("POST", T, "/rest/v1/rpc/get_invoice").bearer(ids.get("A").accessToken).body(shared + "2}"), 200, "[{\"id\":2}]");
        settle();
        assertEquals(2, sent.size());
    }

    /** A selected item that counts how often anything is read from it. */
    private static HttpRequestResponse counted(HttpRequest q, java.util.concurrent.atomic.AtomicInteger reads) {
        Map<String, Function<Object[], Object>> m = new HashMap<>();
        m.put("request", a -> { reads.incrementAndGet(); return q; });
        m.put("response", a -> { reads.incrementAndGet(); return plain(200, "[]"); });
        return fake(HttpRequestResponse.class, m);
    }

    private ContextMenu menu() {
        return new ContextMenu(engine, det, new PublicResources(), new AccessPolicy());
    }

    @Test public void aLargeSelectionIsNotInspectedWhileTheMenuIsBuilt() throws Exception {
        login(T, "A", "rtA");
        login(T, "B", "rtB");
        engine.settings.anonTest = false;
        java.util.concurrent.atomic.AtomicInteger reads = new java.util.concurrent.atomic.AtomicInteger();
        List<HttpRequestResponse> selection = new ArrayList<>();
        String tokenA = ids.get("A").accessToken;
        for (int i = 0; i <= ContextMenu.PRECHECK_LIMIT; i++) {
            selection.add(counted(r("GET", T, "/rest/v1/notes?id=eq." + i).bearer(tokenA).req(), reads));
        }

        List<java.awt.Component> items = menu().items(selection);

        assertEquals(0, reads.get());
        assertEquals(1, items.size());
        javax.swing.JMenuItem item = (javax.swing.JMenuItem) items.get(0);
        assertTrue(item.isEnabled());
        assertEquals("SupaAuthz: test " + selection.size() + " requests across identities", item.getText());

        item.doClick(0);
        await(() -> sent.size() == selection.size()); // every request replayed once, as B
    }

    @Test public void aSmallSelectionStillSaysWhyItCannotBeTested() {
        List<java.awt.Component> items = menu().items(List.of(
                rr(r("GET", "bank.example.com", "/api/accounts").req(), plain(200, "[]"))));

        javax.swing.JMenuItem item = (javax.swing.JMenuItem) items.get(0);
        assertFalse(item.isEnabled());
        assertTrue(item.getText(), item.getText().startsWith("SupaAuthz: cannot test this request: bank.example.com is not a Supabase host"));
    }

    @Test public void aSmallSelectionOffersTheTestAndTheMarkItems() throws Exception {
        login(T, "A", "rtA");
        login(T, "B", "rtB");
        engine.settings.anonTest = false;
        String tokenA = ids.get("A").accessToken;

        List<java.awt.Component> items = menu().items(List.of(
                rr(r("GET", T, "/rest/v1/notes?id=eq.1").bearer(tokenA).req(), plain(200, "[{\"id\":1}]")),
                rr(r("GET", T, "/rest/v1/notes?id=eq.2").bearer(tokenA).req(), plain(200, "[{\"id\":2}]"))));

        List<String> texts = new ArrayList<>();
        for (java.awt.Component c : items) texts.add(((javax.swing.JMenuItem) c).getText());
        assertEquals(List.of("SupaAuthz: test this request across identities",
                "SupaAuthz: Mark table notes as intended public",
                "SupaAuthz: Mark table notes as shared within org"), texts);

        ((javax.swing.JMenuItem) items.get(0)).doClick(0);
        await(() -> sent.size() == 2);
    }

    @Test public void skippedRequestsOfASelectionAreLoggedOncePerReason() throws Exception {
        List<HttpRequestResponse> selection = new ArrayList<>();
        for (int i = 0; i < 3; i++) selection.add(rr(r("GET", "bank.example.com", "/api/" + i).req(), plain(200, "[]")));

        engine.testManuallyLater(selection);
        await(() -> !logged.isEmpty());
        settle();

        assertEquals(1, logged.size());
        assertTrue(logged.get(0), logged.get(0).startsWith("SupaAuthz: 3 requests not tested: bank.example.com is not a Supabase host"));
        assertTrue(sent.isEmpty());
    }
}
