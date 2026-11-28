package nl.resync.supaauthz;

import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import org.junit.Test;

import java.util.Arrays;
import java.util.List;

import static org.junit.Assert.*;

/**
 * Regression tests for the defects an independent review found in the first
 * round of fixes: tokens crossing projects, ports merged into one project,
 * forged tokens adopted via endpoints that ignore the bearer, tenants merged by
 * a comma in an org name, multi-role identities hiding a leak, and verdicts
 * that were green without a real denial.
 */
public class ReviewFixesTest {

    private static final String H = "abcd.supabase.co";
    private final SupabaseDetector d = new SupabaseDetector();
    private final ResponseComparator c = new ResponseComparator();

    private static HttpRequest req(String method, String path) { return Fakes.request(method, H, path); }
    private static HttpResponse r(int sc, String body) { return Fakes.response(sc, body); }

    // ---- project key: host and port ------------------------------------------------------------

    @Test public void defaultPortsAreNotPartOfTheProjectKey() {
        assertEquals("abcd.supabase.co", SupabaseDetector.host(Fakes.requestOn("ABCD.supabase.co", 443, true, "/rest/v1/t")));
        assertEquals("localhost", SupabaseDetector.host(Fakes.requestOn("localhost", 80, false, "/rest/v1/t")));
    }

    @Test public void twoProjectsOnOneHostDifferByPort() {
        String a = SupabaseDetector.host(Fakes.requestOn("10.0.0.5", 8000, false, "/rest/v1/t"));
        String b = SupabaseDetector.host(Fakes.requestOn("10.0.0.5", 9000, false, "/rest/v1/t"));
        assertEquals("10.0.0.5:8000", a);
        assertEquals("10.0.0.5:9000", b);
        assertNotEquals(a, b);
    }

    @Test public void httpsOnPort80AndHttpOnPort443KeepTheirPort() {
        assertEquals("x.example.com:80", SupabaseDetector.host(Fakes.requestOn("x.example.com", 80, true, "/")));
        assertEquals("x.example.com:443", SupabaseDetector.host(Fakes.requestOn("x.example.com", 443, false, "/")));
    }

    @Test public void identityOfOnePortIsNotAnIdentityOfTheOther() {
        IdentityStore store = new IdentityStore();
        String a = SupabaseDetector.host(Fakes.requestOn("10.0.0.5", 8000, false, "/rest/v1/t"));
        String b = SupabaseDetector.host(Fakes.requestOn("10.0.0.5", 9000, false, "/rest/v1/t"));
        String token = Fakes.userJwt("u1", 2000L);
        store.observeRaw(token, false, Identity.SRC_HEADER, a, true);
        store.observeRaw(Fakes.anonJwt("a"), true, Identity.SRC_HEADER, a, false);

        assertEquals(1, store.active(a).size());
        assertTrue(store.active(b).isEmpty());
        assertNull(store.matchByAuthorization("Bearer " + token, b));
        assertNull(store.anonKey(b));
    }

    @Test public void storageHostBelongsToItsProject() {
        assertEquals("abcd.supabase.co",
                SupabaseDetector.host(Fakes.requestOn("abcd.storage.supabase.co", 443, true, "/storage/v1/object/list/docs")));
        assertTrue(d.isSupabaseHost(Fakes.requestOn("abcd.storage.supabase.co", 443, true, "/storage/v1/object/list/docs")));
    }

    @Test public void extraHostMatchesByNameOrByNameAndPort() {
        d.extraHosts.add("db.example.com");
        d.extraHosts.add("127.0.0.1:54321");
        assertTrue(d.isExtraHost(Fakes.requestOn("db.example.com", 8443, true, "/rest/v1/t")));
        assertTrue(d.isSupabaseHost(Fakes.requestOn("127.0.0.1", 54321, false, "/rest/v1/t")));
        assertFalse(d.isSupabaseHost(Fakes.requestOn("127.0.0.1", 54322, false, "/rest/v1/t")));
        assertFalse(d.isExtraHost(Fakes.requestOn("abcd.supabase.co", 443, true, "/rest/v1/t")));
    }

    // ---- which endpoints prove a bearer token ---------------------------------------------------

    @Test public void postgrestVerifiesTheBearer() {
        assertTrue(d.verifiesBearer(req("GET", "/rest/v1/invoices?id=eq.1")));
        assertTrue(d.verifiesBearer(req("POST", "/rest/v1/rpc/fn")));
    }

    @Test public void authEndpointsThatActOnTheUserVerifyTheBearer() {
        assertTrue(d.verifiesBearer(req("GET", "/auth/v1/user")));
        assertTrue(d.verifiesBearer(req("POST", "/auth/v1/logout?scope=global")));
        assertTrue(d.verifiesBearer(req("GET", "/auth/v1/factors/123/challenge")));
    }

    @Test public void authEndpointsThatIgnoreTheBearerProveNothing() {
        for (String p : Arrays.asList("/auth/v1/settings", "/auth/v1/token?grant_type=password",
                "/auth/v1/token?grant_type=refresh_token", "/auth/v1/signup", "/auth/v1/otp", "/auth/v1/recover",
                "/auth/v1/verify", "/auth/v1/authorize?provider=google", "/auth/v1/callback", "/auth/v1/users")) {
            assertFalse(p, d.verifiesBearer(req("POST", p)));
        }
    }

    @Test public void storageVerifiesTheBearerExceptOnPublicAndSignedRoutes() {
        assertTrue(d.verifiesBearer(req("GET", "/storage/v1/object/authenticated/docs/a.pdf")));
        assertTrue(d.verifiesBearer(req("POST", "/storage/v1/object/list/docs")));
        assertTrue(d.verifiesBearer(req("GET", "/storage/v1/object/docs/a.pdf")));
        assertTrue(d.verifiesBearer(req("GET", "/storage/v1/render/image/authenticated/docs/a.png")));
        assertFalse(d.verifiesBearer(req("GET", "/storage/v1/object/public/avatars/a.png")));
        assertFalse(d.verifiesBearer(req("GET", "/storage/v1/object/sign/docs/a.pdf?token=x")));
        assertFalse(d.verifiesBearer(req("PUT", "/storage/v1/object/upload/sign/docs/a.pdf?token=x")));
        assertFalse(d.verifiesBearer(req("GET", "/storage/v1/object/info/public/avatars/a.png")));
        assertFalse(d.verifiesBearer(req("GET", "/storage/v1/render/image/public/avatars/a.png")));
    }

    @Test public void functionsAndOtherHostsProveNothing() {
        assertFalse(d.verifiesBearer(req("POST", "/functions/v1/send-mail")));
        assertFalse(d.verifiesBearer(Fakes.request("GET", "example.com", "/rest/v1/t")));
    }

    // ---- edge functions are never a "read" ------------------------------------------------------

    @Test public void aGetEdgeFunctionIsNotReadOnly() {
        assertFalse(d.isReadOnly(req("GET", "/functions/v1/send-report")));
        assertFalse(d.isReadOnly(req("HEAD", "/functions/v1/send-report")));
        assertTrue(d.isReadOnly(req("GET", "/rest/v1/invoices")));
    }

    @Test public void signedUrlIsToldApartFromAPublicBucketUrl() {
        assertTrue(d.isSignedUrl(req("GET", "/storage/v1/object/sign/docs/a.pdf?token=x")));
        assertFalse(d.isSignedUrl(req("GET", "/storage/v1/object/public/avatars/a.png")));
        assertNotNull(d.publicByDesign(req("GET", "/storage/v1/object/public/avatars/a.png")));
    }

    // ---- comparator ------------------------------------------------------------------------------

    private Verdict write(HttpResponse replay) {
        return c.compare(r(200, "[{\"id\":1}]"), replay, false, false, false, false);
    }

    @Test public void rpcExceptionThatIsABusinessRuleIsNotADenial() {
        assertEquals(Verdict.REVIEW, write(r(400, "{\"code\":\"P0001\",\"message\":\"insufficient funds\"}")));
        assertEquals(Verdict.REVIEW, write(r(400, "{\"code\":\"P0001\",\"message\":\"invoice already paid\"}")));
    }

    @Test public void rpcExceptionWordedAsARefusalIsADenial() {
        assertEquals(Verdict.SECURE, write(r(400, "{\"code\":\"P0001\",\"message\":\"Access denied\"}")));
        assertEquals(Verdict.SECURE, write(r(400, "{\"code\":\"P0001\",\"message\":\"You are not allowed to do this\"}")));
        assertEquals(Verdict.SECURE, write(r(400, "{\"code\":\"P0001\",\"message\":\"Unauthorized\"}")));
        assertEquals(Verdict.SECURE, write(r(400, "{\"code\":\"P0001\",\"message\":\"invoice not found\"}")));
    }

    @Test public void htmlBlockPageIsNotADenial() {
        String page = "<!DOCTYPE html><html><head><title>Attention Required! | Cloudflare</title></head></html>";
        assertEquals(Verdict.ERROR, write(r(403, page)));
        assertEquals(Verdict.ERROR, write(r(404, "  <html><body>Not Found</body></html>")));
        assertEquals(Verdict.SECURE, write(r(403, "{\"code\":\"42501\",\"message\":\"permission denied for table x\"}")));
        assertEquals(Verdict.SECURE, write(r(404, "")));
    }

    @Test public void estimatedCountProvesNothingEitherWay() {
        HttpResponse owner = Fakes.headResponse(200, "0-24/573");
        assertEquals(Verdict.REVIEW, c.compare(owner, Fakes.headResponse(200, "0-24/573"), true, false, true, true, false));
        assertEquals(Verdict.REVIEW, c.compare(owner, Fakes.headResponse(200, "*/0"), true, false, true, true, false));
        // With count=exact the same responses are conclusive.
        assertEquals(Verdict.CRITICAL, c.compare(owner, Fakes.headResponse(200, "0-24/573"), true, false, true, true, true));
        assertEquals(Verdict.SECURE, c.compare(owner, Fakes.headResponse(200, "*/0"), true, false, true, true, true));
    }

    // ---- org names with a comma -------------------------------------------------------------------

    @Test public void pathListKeepsElementsWithCommasApart() {
        assertEquals(List.of("Acme, Inc", "Beta"), MiniJson.pathList("{\"o\":[\"Acme, Inc\",\"Beta\"]}", "o"));
        assertEquals(List.of("Acme, Inc"), MiniJson.pathList("{\"o\":\"Acme, Inc\"}", "o"));
        assertEquals(List.of("42"), MiniJson.pathList("{\"o\":42}", "o"));
        assertNull(MiniJson.pathList("{\"o\":{}}", "o"));
        assertNull(MiniJson.pathList("{\"o\":[]}", "o"));
    }

    private static AccessPolicy claimPolicy() {
        AccessPolicy p = new AccessPolicy();
        p.setRanking("employee < admin");
        p.setOrgClaimPath("orgs");
        return p;
    }

    @Test public void orgClaimsSharingOnlyAWordAfterACommaAreDifferentTenants() {
        AccessPolicy p = claimPolicy();
        Identity employee = Fakes.identity("e", "Emp", "employee");
        employee.claims = "{\"orgs\":[\"Acme, Inc\"]}";
        Identity admin = Fakes.identity("a", "Admin", "admin");
        admin.claims = "{\"orgs\":[\"Foo, Inc\"]}";

        AccessPolicy.Decision dec = p.decide(employee, admin, null);

        assertFalse(dec.expected);
        assertTrue(dec.label, dec.label.startsWith("cross-tenant"));
    }

    @Test public void stringOrgClaimWithACommaIsOneOrg() {
        AccessPolicy p = claimPolicy();
        Identity x = Fakes.identity("x", "X", "employee");
        x.claims = "{\"orgs\":\"Acme, Inc\"}";
        assertEquals(1, p.orgs(x).size());
        assertTrue(p.orgs(x).contains("acme, inc"));
    }

    @Test public void typedOrgsAreStillCommaSeparated() {
        AccessPolicy p = claimPolicy();
        Identity x = Fakes.identity("x", "X", "employee");
        p.setOrg("x", "Acme, Beta");
        assertEquals(2, p.orgs(x).size());
    }

    // ---- several roles -----------------------------------------------------------------------------

    private static AccessPolicy ranked() {
        AccessPolicy p = new AccessPolicy();
        p.setRanking("employee < manager < admin");
        return p;
    }

    @Test public void replayerWithALowerRoleAmongItsRolesIsNotHigher() {
        AccessPolicy p = ranked();
        Identity owner = Fakes.identity("o", "Owner", "employee");
        Identity replay = Fakes.identity("r", "Replay", "employee,manager"); // manager elsewhere, perhaps

        AccessPolicy.Decision dec = p.decide(owner, replay, null);

        assertFalse(dec.expected);
        assertTrue(dec.label, dec.label.startsWith("same-org peer"));
    }

    @Test public void replayerWhoseEveryRankedRoleIsHigherIsExpected() {
        AccessPolicy p = ranked();
        Identity owner = Fakes.identity("o", "Owner", "employee");
        Identity replay = Fakes.identity("r", "Replay", "manager,admin");
        assertTrue(p.decide(owner, replay, null).expected);
    }

    @Test public void equalTopRankIsAPeerNotAnEscalation() {
        AccessPolicy p = ranked();
        Identity owner = Fakes.identity("o", "Owner", "admin");
        Identity replay = Fakes.identity("r", "Replay", "admin,manager");

        AccessPolicy.Decision dec = p.decide(owner, replay, null);

        assertFalse(dec.expected);
        assertTrue(dec.label, dec.label.startsWith("same-org peer"));
    }

    @Test public void lowerTopRankIsAnEscalation() {
        AccessPolicy p = ranked();
        Identity owner = Fakes.identity("o", "Owner", "admin");
        Identity replay = Fakes.identity("r", "Replay", "employee,manager");
        AccessPolicy.Decision dec = p.decide(owner, replay, null);
        assertFalse(dec.expected);
        assertTrue(dec.label, dec.label.startsWith("privilege escalation"));
    }

    @Test public void overlappingRolesCanStillBeSharedWithinOrg() {
        AccessPolicy p = ranked();
        p.markOrgShared("table:projects");
        Identity owner = Fakes.identity("o", "Owner", "employee");
        Identity replay = Fakes.identity("r", "Replay", "employee,manager");
        assertTrue(p.decide(owner, replay, "table:projects").expected);
    }
}
