package nl.resync.supaauthz;

import burp.api.montoya.http.message.requests.HttpRequest;
import org.junit.Test;

import java.util.HashMap;
import java.util.Map;

import static org.junit.Assert.*;

public class SupabaseDetectorTest {

    private static final String H = "abc.supabase.co";
    private final SupabaseDetector d = new SupabaseDetector();

    private static HttpRequest get(String path) { return Fakes.request("GET", H, path); }
    private static HttpRequest post(String path) { return Fakes.request("POST", H, path); }
    private static String pat(String method, String path) { return SupabaseDetector.endpointPattern(method, path, null, null); }

    // ---- endpointPattern ---------------------------------------------------------------

    @Test public void patternStripsEqValueAndKeepsSelect() {
        assertEquals("GET invoices?id=eq.*&select=*,customer(*)",
                pat("GET", "/rest/v1/invoices?id=eq.42&select=*,customer(*)"));
    }

    @Test public void patternWithoutQuery() { assertEquals("GET invoices", pat("GET", "/rest/v1/invoices")); }

    @Test public void patternSortsParameters() {
        assertEquals("GET t?a=eq.*&b=eq.*", pat("GET", "/rest/v1/t?b=eq.1&a=eq.2"));
    }

    @Test public void patternInValueBecomesStar() {
        assertEquals("GET t?id=in.*", pat("GET", "/rest/v1/t?id=in.(1,2,3)"));
    }

    @Test public void patternNotEqValueBecomesStar() {
        assertEquals("GET t?status=not.eq.*", pat("GET", "/rest/v1/t?status=not.eq.draft"));
    }

    @Test public void patternCsValueBecomesStar() {
        assertEquals("GET t?tags=cs.*", pat("GET", "/rest/v1/t?tags=cs.%7Ba,b%7D"));
    }

    @Test public void patternOrderValueIsStar() {
        assertEquals("GET t?order=*", pat("GET", "/rest/v1/t?order=created_at.desc"));
    }

    @Test public void patternLimitValueIsStar() { assertEquals("GET t?limit=*", pat("GET", "/rest/v1/t?limit=10")); }

    @Test public void patternOffsetValueIsStar() { assertEquals("GET t?offset=*", pat("GET", "/rest/v1/t?offset=20")); }

    @Test public void patternOrGroupKeepsStructure() {
        assertEquals("GET t?or=(a.eq.*,b.gt.*)", pat("GET", "/rest/v1/t?or=(a.eq.1,b.gt.5)"));
    }

    @Test public void patternNestedAndInsideOrKeepsStructure() {
        assertEquals("GET t?or=(a.eq.*,and(b.is.*,c.gt.*))",
                pat("GET", "/rest/v1/t?or=(a.eq.1,and(b.is.null,c.gt.5))"));
    }

    @Test public void patternAndGroupKeepsStructure() {
        assertEquals("GET t?and=(a.gte.*,a.lte.*)", pat("GET", "/rest/v1/t?and=(a.gte.1,a.lte.9)"));
    }

    @Test public void patternOrGroupKeepsNot() {
        assertEquals("GET t?or=(a.not.eq.*,b.eq.*)", pat("GET", "/rest/v1/t?or=(a.not.eq.1,b.eq.2)"));
    }

    @Test public void patternOnConflictIsKept() {
        assertEquals("POST t?on_conflict=id", pat("POST", "/rest/v1/t?on_conflict=id"));
    }

    @Test public void patternColumnsIsKept() {
        assertEquals("POST t?columns=a,b", pat("POST", "/rest/v1/t?columns=a,b"));
    }

    @Test public void patternUnknownOperatorBecomesStar() {
        assertEquals("GET t?x=*", pat("GET", "/rest/v1/t?x=whatever.1"));
    }

    @Test public void patternOperatorWithModifier() {
        assertEquals("GET t?x=like(any).*", pat("GET", "/rest/v1/t?x=like(any).a*"));
    }

    @Test public void patternMethodIsUppercased() {
        assertEquals("GET t", SupabaseDetector.endpointPattern("get", "/rest/v1/t", null, null));
    }

    @Test public void patternRpcPostReducedToTopLevelArgumentNames() {
        assertEquals("POST rpc/get_invoice {invoice_id}",
                SupabaseDetector.endpointPattern("POST", "/rest/v1/rpc/get_invoice", null, "{\"invoice_id\": 42}"));
    }

    @Test public void patternRpcPostIgnoresNestedKeys() {
        assertEquals("POST rpc/f {a, b}",
                SupabaseDetector.endpointPattern("POST", "/rest/v1/rpc/f", null, "{\"a\":{\"inner\":1},\"b\":[{\"x\":2}]}"));
    }

    @Test public void patternRpcPostEmptyBody() {
        assertEquals("POST rpc/f {}", SupabaseDetector.endpointPattern("POST", "/rest/v1/rpc/f", null, "{}"));
    }

    @Test public void patternRpcPostNonObjectBodyAddsNothing() {
        assertEquals("POST rpc/f", SupabaseDetector.endpointPattern("POST", "/rest/v1/rpc/f", null, "[1,2]"));
    }

    @Test public void patternRpcGetArgsBecomeStar() {
        assertEquals("GET rpc/f?invoice_id=*", pat("GET", "/rest/v1/rpc/f?invoice_id=42"));
    }

    @Test public void patternNonPublicSchemaPrefixesTable() {
        assertEquals("GET api.invoices?id=eq.*",
                SupabaseDetector.endpointPattern("GET", "/rest/v1/invoices?id=eq.1", "api", null));
    }

    @Test public void patternPublicSchemaProfileAddsNoPrefix() {
        assertEquals("GET invoices", SupabaseDetector.endpointPattern("GET", "/rest/v1/invoices", "public", null));
        assertEquals("GET invoices", SupabaseDetector.endpointPattern("GET", "/rest/v1/invoices", "PUBLIC", null));
    }

    @Test public void patternNonPublicSchemaPrefixesRpc() {
        assertEquals("POST rpc/api.f {x}",
                SupabaseDetector.endpointPattern("POST", "/rest/v1/rpc/f", "api", "{\"x\":1}"));
    }

    @Test public void patternStorageObjectPathCutAfterBucket() {
        assertEquals("GET object/public/avatars/*", pat("GET", "/storage/v1/object/public/avatars/u1/a.png"));
    }

    @Test public void patternStorageAuthenticated() {
        assertEquals("GET object/authenticated/docs/*", pat("GET", "/storage/v1/object/authenticated/docs/a.pdf"));
    }

    @Test public void patternStorageListShowsBucketOnly() {
        assertEquals("POST object/list/docs", pat("POST", "/storage/v1/object/list/docs"));
    }

    @Test public void patternStorageMove() { assertEquals("POST object/move", pat("POST", "/storage/v1/object/move")); }

    @Test public void patternRenderImage() {
        assertEquals("GET render/image/authenticated/docs/*", pat("GET", "/storage/v1/render/image/authenticated/docs/a.png"));
    }

    @Test public void patternFunction() {
        assertEquals("POST functions/send-mail", pat("POST", "/functions/v1/send-mail"));
    }

    @Test public void patternUrlDecodesPath() {
        assertEquals("GET my table", pat("GET", "/rest/v1/my%20table"));
    }

    @Test public void patternNullPathReturnsMethod() {
        assertEquals("GET", SupabaseDetector.endpointPattern("GET", null, null, null));
    }

    @Test public void patternFromRequestUsesRpcBodyForPost() {
        HttpRequest r = Fakes.request("POST", H, "/rest/v1/rpc/f", "{\"a\":1,\"b\":2}");
        assertEquals("POST rpc/f {a, b}", d.endpointPattern(r));
    }

    @Test public void patternFromRequestUsesAcceptProfile() {
        Map<String, String> h = new HashMap<>();
        h.put("Accept-Profile", "api");
        HttpRequest r = Fakes.request("GET", H, "/rest/v1/invoices", "", h);
        assertEquals("GET api.invoices", d.endpointPattern(r));
    }

    @Test public void patternFromRequestFallsBackToContentProfile() {
        Map<String, String> h = new HashMap<>();
        h.put("Content-Profile", "api");
        HttpRequest r = Fakes.request("POST", H, "/rest/v1/invoices", "", h);
        assertEquals("POST api.invoices", d.endpointPattern(r));
    }

    // ---- resourceKey -------------------------------------------------------------------------

    private static String key(String path) { return SupabaseDetector.resourceKey(path, null); }

    @Test public void keyTable() { assertEquals("table:invoices", key("/rest/v1/invoices?id=eq.1")); }
    @Test public void keyRpc() { assertEquals("rpc:get_invoice", key("/rest/v1/rpc/get_invoice")); }
    @Test public void keyTableInSchema() { assertEquals("table:api.invoices", SupabaseDetector.resourceKey("/rest/v1/invoices", "api")); }
    @Test public void keyRpcInSchema() { assertEquals("rpc:api.f", SupabaseDetector.resourceKey("/rest/v1/rpc/f", "api")); }
    @Test public void keyPublicSchemaHasNoPrefix() { assertEquals("table:invoices", SupabaseDetector.resourceKey("/rest/v1/invoices", "public")); }
    @Test public void keyRestRootIsNull() { assertNull(key("/rest/v1/")); }
    @Test public void keyFunction() { assertEquals("function:send-mail", key("/functions/v1/send-mail/sub")); }
    @Test public void keyFunctionNoSubpath() { assertEquals("function:send-mail", key("/functions/v1/send-mail")); }
    @Test public void keyPublicBucket() { assertEquals("bucket:avatars", key("/storage/v1/object/public/avatars/u1/a.png")); }
    @Test public void keyBucketLiterallyNamedPublicWithTwoSegments() {
        assertEquals("bucket:public", key("/storage/v1/object/public/logo.png"));
    }
    @Test public void keyBucketNamedPublicWithPublicQualifier() {
        assertEquals("bucket:public", key("/storage/v1/object/public/public/a.png"));
    }
    @Test public void keyAuthenticated() { assertEquals("bucket:docs", key("/storage/v1/object/authenticated/docs/a.png")); }
    @Test public void keyPlainObjectPath() { assertEquals("bucket:docs", key("/storage/v1/object/docs/a.png")); }
    @Test public void keyList() { assertEquals("bucket:docs", key("/storage/v1/object/list/docs")); }
    @Test public void keySign() { assertEquals("bucket:docs", key("/storage/v1/object/sign/docs/a.png?token=x")); }
    @Test public void keyInfoAuthenticated() { assertEquals("bucket:docs", key("/storage/v1/object/info/authenticated/docs/a.png")); }
    @Test public void keyInfoPublic() { assertEquals("bucket:docs", key("/storage/v1/object/info/public/docs/a.png")); }
    @Test public void keyInfoPlain() { assertEquals("bucket:docs", key("/storage/v1/object/info/docs/a.png")); }
    @Test public void keyUploadSign() { assertEquals("bucket:docs", key("/storage/v1/object/upload/sign/docs/a.png")); }
    @Test public void keyRenderAuthenticated() { assertEquals("bucket:docs", key("/storage/v1/render/image/authenticated/docs/a.png")); }
    @Test public void keyRenderPublic() { assertEquals("bucket:docs", key("/storage/v1/render/image/public/docs/a.png")); }
    @Test public void keyMoveIsNull() { assertNull(key("/storage/v1/object/move")); }
    @Test public void keyCopyIsNull() { assertNull(key("/storage/v1/object/copy")); }
    @Test public void keyAuthIsNull() { assertNull(key("/auth/v1/token")); }
    @Test public void keyNullIsNull() { assertNull(SupabaseDetector.resourceKey(null, null)); }
    @Test public void keyBucketIsUrlDecoded() { assertEquals("bucket:my docs", key("/storage/v1/object/list/my%20docs")); }

    @Test public void keyFromRequestOnSupabaseHost() {
        assertEquals("table:invoices", d.resourceKey(get("/rest/v1/invoices")));
    }

    @Test public void keyFromRequestUsesProfileHeader() {
        Map<String, String> h = new HashMap<>();
        h.put("Accept-Profile", "api");
        assertEquals("table:api.invoices", d.resourceKey(Fakes.request("GET", H, "/rest/v1/invoices", "", h)));
    }

    @Test public void keyFromRequestOnOtherHostIsNull() {
        assertNull(d.resourceKey(Fakes.request("GET", "example.com", "/rest/v1/invoices")));
    }

    @Test public void coverageResourceFallsBackToOtherPath() {
        assertEquals("other:/storage/v1/object/move", d.coverageResource(post("/storage/v1/object/move")));
    }

    @Test public void coverageResourceStripsQueryInFallback() {
        assertEquals("other:/rest/v1/", d.coverageResource(get("/rest/v1/?x=1")));
    }

    @Test public void coverageResourceUsesKeyWhenAvailable() {
        assertEquals("bucket:docs", d.coverageResource(get("/storage/v1/object/list/docs")));
    }

    // ---- storageSegments / qualifiers --------------------------------------------------------------

    @Test public void storageSegmentsObject() {
        assertArrayEquals(new String[]{"public", "b", "x.png"}, SupabaseDetector.storageSegments("/storage/v1/object/public/b/x.png"));
    }

    @Test public void storageSegmentsRender() {
        assertArrayEquals(new String[]{"authenticated", "b", "x.png"},
                SupabaseDetector.storageSegments("/storage/v1/render/image/authenticated/b/x.png"));
    }

    @Test public void storageSegmentsOtherPathIsNull() {
        assertNull(SupabaseDetector.storageSegments("/rest/v1/x"));
        assertNull(SupabaseDetector.storageSegments("/storage/v1/bucket"));
    }

    @Test public void qualifiersPublicNeedsThreeSegments() {
        assertEquals(1, SupabaseDetector.qualifiers(new String[]{"public", "b", "o"}));
        assertEquals(0, SupabaseDetector.qualifiers(new String[]{"public", "o"}));
        assertEquals(0, SupabaseDetector.qualifiers(new String[]{"public"}));
    }

    @Test public void qualifiersListNeedsTwoSegments() {
        assertEquals(1, SupabaseDetector.qualifiers(new String[]{"list", "b"}));
        assertEquals(0, SupabaseDetector.qualifiers(new String[]{"list"}));
    }

    @Test public void qualifiersInfo() {
        assertEquals(2, SupabaseDetector.qualifiers(new String[]{"info", "authenticated", "b", "o"}));
        assertEquals(1, SupabaseDetector.qualifiers(new String[]{"info", "b", "o"}));
    }

    @Test public void qualifiersUploadSign() {
        assertEquals(2, SupabaseDetector.qualifiers(new String[]{"upload", "sign", "b", "o"}));
    }

    @Test public void qualifiersPlainBucket() {
        assertEquals(0, SupabaseDetector.qualifiers(new String[]{"docs", "a.png"}));
    }

    // ---- hosts ------------------------------------------------------------------------------------

    private boolean host(String host) { return d.isSupabaseHost(Fakes.request("GET", host, "/rest/v1/t")); }

    @Test public void supabaseCoSubdomainIsSupabaseHost() { assertTrue(host("abc.supabase.co")); }
    @Test public void hostCheckIsCaseInsensitive() { assertTrue(host("ABC.Supabase.CO")); }
    @Test public void evilLookalikeIsNotSupabaseHost() { assertFalse(host("evil-supabase.co.attacker.com")); }
    @Test public void notsupabaseCoIsNotSupabaseHost() { assertFalse(host("notsupabase.co")); }
    @Test public void bareSupabaseCoIsNotAProjectHost() { assertFalse(host("supabase.co")); }
    @Test public void unrelatedHostIsNotSupabaseHost() { assertFalse(host("example.com")); }
    @Test public void emptyHostIsNotSupabaseHost() { assertFalse(host("")); }

    @Test public void extraHostCounts() {
        d.extraHosts.add("db.example.com");
        assertTrue(host("db.example.com"));
    }

    @Test public void extraHostMatchIsCaseInsensitive() {
        d.extraHosts.add("DB.Example.com");
        assertTrue(host("db.EXAMPLE.com"));
    }

    @Test public void extraHostDoesNotMatchSubdomainsOrSuffixes() {
        d.extraHosts.add("example.com");
        assertFalse(host("db.example.com"));
        assertFalse(host("notexample.com"));
    }

    @Test public void blankExtraHostMatchesNothing() {
        d.extraHosts.add(" ");
        assertFalse(host("example.com"));
    }

    @Test public void hostHelperLowerCases() {
        assertEquals("abc.supabase.co", SupabaseDetector.host(Fakes.request("GET", "ABC.supabase.co", "/")));
    }

    @Test public void hostHelperNullRequestIsEmpty() { assertEquals("", SupabaseDetector.host(null)); }

    // ---- request classification ---------------------------------------------------------------

    @Test public void restRequestIsDataRequest() { assertTrue(d.isDataRequest(get("/rest/v1/invoices"))); }
    @Test public void rpcIsDataRequest() { assertTrue(d.isDataRequest(post("/rest/v1/rpc/f"))); }
    @Test public void storageObjectIsDataRequest() { assertTrue(d.isDataRequest(get("/storage/v1/object/public/b/o"))); }
    @Test public void renderImageIsDataRequest() { assertTrue(d.isDataRequest(get("/storage/v1/render/image/authenticated/b/o.png"))); }
    @Test public void authIsNotDataRequest() { assertFalse(d.isDataRequest(post("/auth/v1/token"))); }
    @Test public void functionIsNotDataRequest() { assertFalse(d.isDataRequest(post("/functions/v1/f"))); }
    @Test public void dataRequestOnOtherHostIsFalse() {
        assertFalse(d.isDataRequest(Fakes.request("GET", "example.com", "/rest/v1/invoices")));
    }

    @Test public void functionIsFunction() { assertTrue(d.isFunction(post("/functions/v1/send-mail"))); }
    @Test public void restIsNotFunction() { assertFalse(d.isFunction(get("/rest/v1/x"))); }
    @Test public void functionOnOtherHostIsNotFunction() {
        assertFalse(d.isFunction(Fakes.request("POST", "example.com", "/functions/v1/f")));
    }

    @Test public void getIsReadOnly() { assertTrue(d.isReadOnly(get("/rest/v1/t"))); }
    @Test public void headIsReadOnly() { assertTrue(d.isReadOnly(Fakes.request("HEAD", H, "/rest/v1/t"))); }
    @Test public void lowerCaseGetIsReadOnly() { assertTrue(d.isReadOnly(Fakes.request("get", H, "/rest/v1/t"))); }
    @Test public void storageListPostIsReadOnly() { assertTrue(d.isReadOnly(post("/storage/v1/object/list/docs"))); }
    @Test public void otherPostIsNotReadOnly() { assertFalse(d.isReadOnly(post("/rest/v1/t"))); }
    @Test public void rpcPostIsNotReadOnly() { assertFalse(d.isReadOnly(post("/rest/v1/rpc/f"))); }
    @Test public void storageUploadPostIsNotReadOnly() { assertFalse(d.isReadOnly(post("/storage/v1/object/docs/a.png"))); }
    @Test public void storageMovePostIsNotReadOnly() { assertFalse(d.isReadOnly(post("/storage/v1/object/move"))); }
    @Test public void deleteIsNotReadOnly() { assertFalse(d.isReadOnly(Fakes.request("DELETE", H, "/rest/v1/t?id=eq.1"))); }
    @Test public void patchIsNotReadOnly() { assertFalse(d.isReadOnly(Fakes.request("PATCH", H, "/rest/v1/t?id=eq.1"))); }
    @Test public void listPostOnOtherHostIsNotReadOnly() {
        assertFalse(d.isReadOnly(Fakes.request("POST", "example.com", "/storage/v1/object/list/docs")));
    }

    @Test public void objectDownloadIsStorageObject() { assertTrue(d.isStorageObject(get("/storage/v1/object/authenticated/docs/a.png"))); }
    @Test public void publicObjectIsStorageObject() { assertTrue(d.isStorageObject(get("/storage/v1/object/public/docs/a.png"))); }
    @Test public void renderImageIsStorageObject() { assertTrue(d.isStorageObject(get("/storage/v1/render/image/authenticated/docs/a.png"))); }
    @Test public void listIsNotStorageObject() { assertFalse(d.isStorageObject(post("/storage/v1/object/list/docs"))); }
    @Test public void signIsNotStorageObject() { assertFalse(d.isStorageObject(post("/storage/v1/object/sign/docs/a.png"))); }
    @Test public void uploadSignIsNotStorageObject() { assertFalse(d.isStorageObject(post("/storage/v1/object/upload/sign/docs/a.png"))); }
    @Test public void restIsNotStorageObject() { assertFalse(d.isStorageObject(get("/rest/v1/t"))); }

    // ---- publicByDesign --------------------------------------------------------------------------------

    @Test public void publicBucketGetIsPublicByDesign() {
        assertNotNull(d.publicByDesign(get("/storage/v1/object/public/avatars/u1/a.png")));
    }

    @Test public void publicBucketHeadIsPublicByDesign() {
        assertNotNull(d.publicByDesign(Fakes.request("HEAD", H, "/storage/v1/object/public/avatars/a.png")));
    }

    @Test public void signedUrlWithTokenIsPublicByDesign() {
        assertNotNull(d.publicByDesign(get("/storage/v1/object/sign/docs/a.pdf?token=x")));
    }

    @Test public void signedUrlTokenAfterOtherParamIsPublicByDesign() {
        assertNotNull(d.publicByDesign(get("/storage/v1/object/sign/docs/a.pdf?download=1&token=x")));
    }

    @Test public void signedUrlWithoutTokenIsNotPublicByDesign() {
        assertNull(d.publicByDesign(get("/storage/v1/object/sign/docs/a.pdf")));
    }

    @Test public void signedUrlWithLookalikeParamIsNotPublicByDesign() {
        assertNull(d.publicByDesign(get("/storage/v1/object/sign/docs/a.pdf?mytoken=x")));
    }

    @Test public void authenticatedObjectIsNotPublicByDesign() {
        assertNull(d.publicByDesign(get("/storage/v1/object/authenticated/docs/a.pdf")));
    }

    @Test public void postIsNeverPublicByDesign() {
        assertNull(d.publicByDesign(post("/storage/v1/object/public/avatars/a.png")));
        assertNull(d.publicByDesign(post("/storage/v1/object/sign/docs/a.pdf?token=x")));
    }

    @Test public void restIsNotPublicByDesign() { assertNull(d.publicByDesign(get("/rest/v1/countries"))); }

    @Test public void publicByDesignOnOtherHostIsNull() {
        assertNull(d.publicByDesign(Fakes.request("GET", "example.com", "/storage/v1/object/public/a/b.png")));
    }

    // ---- pageLimit ---------------------------------------------------------------------

    @Test public void pageLimitIsUnboundedWithoutLimitOrRange() {
        assertEquals(Integer.MAX_VALUE, SupabaseDetector.pageLimit("/rest/v1/t?id=eq.1", null));
        assertEquals(Integer.MAX_VALUE, SupabaseDetector.pageLimit("/rest/v1/t", ""));
    }

    @Test public void pageLimitReadsTheLimitParameter() {
        assertEquals(20, SupabaseDetector.pageLimit("/rest/v1/t?select=*&limit=20", null));
        assertEquals(20, SupabaseDetector.pageLimit("/rest/v1/t?limit=20&offset=0", null));
    }

    @Test public void pageLimitIgnoresAnEmbeddedLimit() {
        assertEquals(Integer.MAX_VALUE, SupabaseDetector.pageLimit("/rest/v1/t?comments.limit=5", null));
    }

    @Test public void anOffsetMeansNothingCanBeConcluded() {
        assertEquals(0, SupabaseDetector.pageLimit("/rest/v1/t?limit=20&offset=40", null));
        assertEquals(0, SupabaseDetector.pageLimit("/rest/v1/t", "25-49"));
        assertEquals(0, SupabaseDetector.pageLimit("/rest/v1/t?limit=abc", null));
        assertEquals(0, SupabaseDetector.pageLimit("/rest/v1/t", "garbage"));
    }

    @Test public void pageLimitReadsTheRangeHeader() {
        assertEquals(25, SupabaseDetector.pageLimit("/rest/v1/t", "0-24"));
        assertEquals(Integer.MAX_VALUE, SupabaseDetector.pageLimit("/rest/v1/t", "0-"));
        assertEquals(10, SupabaseDetector.pageLimit("/rest/v1/t?limit=10", "0-24"));
    }
}
