package nl.resync.supaauthz;

import burp.api.montoya.http.message.responses.HttpResponse;
import org.junit.Test;

import java.nio.charset.StandardCharsets;

import static org.junit.Assert.*;

public class ResponseComparatorTest {

    private final ResponseComparator c = new ResponseComparator();

    private static HttpResponse r(int sc, String body) { return Fakes.response(sc, body); }

    /** JSON read: owner got 200 with a row. */
    private Verdict read(HttpResponse replay, boolean anon) {
        return c.compare(r(200, "[{\"id\":1}]"), replay, anon, false, true, false);
    }

    private Verdict write(HttpResponse replay) {
        return c.compare(r(200, "[{\"id\":1}]"), replay, false, false, false, false);
    }

    // ---- status classes ----------------------------------------------------

    @Test public void nullReplayIsError() {
        assertEquals(Verdict.ERROR, c.compare(r(200, "[{}]"), null, false, false, true, false));
    }

    @Test public void status500IsError() { assertEquals(Verdict.ERROR, read(r(500, ""), false)); }
    @Test public void status502IsError() { assertEquals(Verdict.ERROR, read(r(502, "bad gateway"), false)); }
    @Test public void status503IsError() { assertEquals(Verdict.ERROR, read(r(503, ""), true)); }

    @Test public void status100IsReview() { assertEquals(Verdict.REVIEW, read(r(100, ""), false)); }
    @Test public void status301IsReview() { assertEquals(Verdict.REVIEW, read(r(301, ""), false)); }
    @Test public void status302IsReview() { assertEquals(Verdict.REVIEW, read(r(302, ""), true)); }
    @Test public void status304IsReview() { assertEquals(Verdict.REVIEW, read(r(304, ""), false)); }

    // ---- 4xx ---------------------------------------------------------------

    @Test public void status401IsSecure() { assertEquals(Verdict.SECURE, read(r(401, "{\"message\":\"permission denied\"}"), true)); }
    @Test public void status403IsSecure() { assertEquals(Verdict.SECURE, read(r(403, "{\"code\":\"42501\"}"), false)); }
    @Test public void status404IsSecure() { assertEquals(Verdict.SECURE, read(r(404, ""), false)); }
    @Test public void status406IsSecure() { assertEquals(Verdict.SECURE, read(r(406, "{\"code\":\"PGRST116\"}"), false)); }
    @Test public void status401EmptyBodyIsSecure() { assertEquals(Verdict.SECURE, read(r(401, ""), true)); }

    @Test public void status429IsErrorNeverSecure() { assertEquals(Verdict.ERROR, read(r(429, "{\"message\":\"rate limit\"}"), false)); }
    @Test public void status408IsError() { assertEquals(Verdict.ERROR, read(r(408, ""), false)); }
    @Test public void status405IsError() { assertEquals(Verdict.ERROR, read(r(405, ""), false)); }
    @Test public void status413IsError() { assertEquals(Verdict.ERROR, read(r(413, ""), false)); }
    @Test public void status429WithDenialLookingBodyIsStillError() {
        assertEquals(Verdict.ERROR, read(r(429, "permission denied \"42501\""), false));
    }

    @Test public void status409IsReview() { assertEquals(Verdict.REVIEW, write(r(409, "{\"code\":\"23505\"}"))); }
    @Test public void status416IsReview() { assertEquals(Verdict.REVIEW, read(r(416, ""), false)); }
    @Test public void status422IsReview() { assertEquals(Verdict.REVIEW, write(r(422, ""))); }

    // ---- 400 -----------------------------------------------------------------

    @Test public void status400StorageNotFoundIsSecure() {
        assertEquals(Verdict.SECURE, read(r(400,
                "{\"statusCode\":\"404\",\"error\":\"not_found\",\"message\":\"Object not found\"}"), false));
    }

    @Test public void status400StatusCode403WithSpacesIsSecure() {
        assertEquals(Verdict.SECURE, read(r(400, "{\"statusCode\": \"403\", \"error\": \"Unauthorized\"}"), false));
    }

    @Test public void status400StatusCode403WithoutSpacesIsSecure() {
        assertEquals(Verdict.SECURE, read(r(400, "{\"statusCode\":\"403\"}"), false));
    }

    @Test public void status400RowLevelSecurityIsSecure() {
        assertEquals(Verdict.SECURE, write(r(400,
                "{\"message\":\"new row violates row-level security policy for table \\\"invoices\\\"\"}")));
    }

    @Test public void status400Postgres42501IsSecure() {
        assertEquals(Verdict.SECURE, write(r(400, "{\"code\":\"42501\",\"message\":\"x\"}")));
    }

    @Test public void status400RpcExceptionP0001IsSecure() {
        assertEquals(Verdict.SECURE, write(r(400, "{\"code\":\"P0001\",\"message\":\"not allowed\"}")));
    }

    @Test public void status400PlainIsReview() {
        assertEquals(Verdict.REVIEW, read(r(400, "{\"message\":\"column foo does not exist\"}"), false));
    }

    @Test public void status400EmptyBodyIsReview() { assertEquals(Verdict.REVIEW, read(r(400, ""), false)); }

    // ---- token / api key rejection -------------------------------------------

    @Test public void expiredJwtOn401IsError() {
        assertEquals(Verdict.ERROR, read(r(401, "{\"code\":\"PGRST301\",\"message\":\"JWT expired\"}"), false));
    }

    @Test public void jwtExpiredTextAloneIsError() {
        assertEquals(Verdict.ERROR, read(r(401, "JWT expired"), false));
    }

    @Test public void pgrst301On401IsError() { assertEquals(Verdict.ERROR, read(r(401, "{\"code\":\"PGRST301\"}"), false)); }
    @Test public void pgrst303On401IsError() { assertEquals(Verdict.ERROR, read(r(401, "{\"code\":\"PGRST303\"}"), false)); }
    @Test public void invalidJwtOn401IsError() { assertEquals(Verdict.ERROR, read(r(401, "{\"msg\":\"invalid JWT: unable to parse\"}"), false)); }

    @Test public void pgrst302IsARealDenial() {
        assertEquals(Verdict.SECURE, read(r(401, "{\"code\":\"PGRST302\",\"message\":\"Anonymous access is disabled\"}"), true));
    }

    @Test public void tokenRejectionReportsReasonFor401() {
        String reason = ResponseComparator.tokenRejection(r(401, "{\"message\":\"JWT expired\"}"), false);
        assertNotNull(reason);
        assertTrue(reason, reason.startsWith("401"));
    }

    @Test public void tokenRejectionNullForPgrst302() {
        assertNull(ResponseComparator.tokenRejection(r(401, "{\"code\":\"PGRST302\"}"), false));
    }

    @Test public void tokenRejectionNullForNullResponse() {
        assertNull(ResponseComparator.tokenRejection(null, false));
    }

    @Test public void tokenRejectionNullFor200() {
        assertNull(ResponseComparator.tokenRejection(r(200, "JWT expired"), false));
    }

    @Test public void tokenRejectionOn403IgnoredForNonStorage() {
        assertNull(ResponseComparator.tokenRejection(r(403, "InvalidJWT"), false));
    }

    @Test public void storage400InvalidJwtIsErrorWhenStorageObject() {
        HttpResponse resp = r(400, "{\"statusCode\":\"400\",\"error\":\"InvalidJWT\",\"message\":\"exp claim timestamp check failed\"}");
        assertEquals(Verdict.ERROR, c.compare(r(200, "abc"), resp, false, true, true, false));
    }

    @Test public void storage403InvalidJwtIsErrorWhenStorageObject() {
        HttpResponse resp = r(403, "{\"statusCode\":\"403\",\"error\":\"InvalidJWT\",\"message\":\"jwt expired\"}");
        assertEquals(Verdict.ERROR, c.compare(r(200, "abc"), resp, false, true, true, false));
    }

    @Test public void storage400InvalidJwtIsNotErrorWhenNotStorageObject() {
        // Without the storage flag a 400 is judged by the denial rules only.
        HttpResponse resp = r(400, "{\"error\":\"InvalidJWT\"}");
        assertEquals(Verdict.REVIEW, read(resp, false));
    }

    @Test public void invalidApiKeyOn401IsError() {
        assertEquals(Verdict.ERROR, read(r(401, "{\"message\":\"Invalid API key\"}"), false));
    }

    @Test public void invalidApiKeyOn403IsError() {
        assertEquals(Verdict.ERROR, read(r(403, "{\"message\":\"Invalid API key\",\"hint\":\"x\"}"), false));
    }

    @Test public void noApiKeyFoundIsError() {
        assertEquals(Verdict.ERROR, read(r(401, "{\"message\":\"No API key found in request\"}"), true));
    }

    @Test public void apiKeyRejectionReason() {
        String reason = ResponseComparator.apiKeyRejection(r(401, "Invalid API key"));
        assertNotNull(reason);
        assertTrue(reason.contains("Invalid API key"));
    }

    @Test public void apiKeyRejectionNullOn404() {
        assertNull(ResponseComparator.apiKeyRejection(r(404, "Invalid API key")));
    }

    @Test public void apiKeyRejectionNullOnOtherBody() {
        assertNull(ResponseComparator.apiKeyRejection(r(401, "permission denied")));
    }

    @Test public void apiKeyRejectionNullForNull() { assertNull(ResponseComparator.apiKeyRejection(null)); }

    // ---- clientError directly --------------------------------------------------

    @Test public void clientErrorNullBodyOn400IsReview() {
        assertEquals(Verdict.REVIEW, ResponseComparator.clientError(400, null));
    }

    @Test public void clientError418IsError() {
        assertEquals(Verdict.ERROR, ResponseComparator.clientError(418, ""));
    }

    // ---- 2xx JSON ------------------------------------------------------------------

    @Test public void emptyArrayOnReadIsSecure() { assertEquals(Verdict.SECURE, read(r(200, "[]"), false)); }
    @Test public void emptyObjectOnReadIsSecure() { assertEquals(Verdict.SECURE, read(r(200, "{}"), false)); }
    @Test public void nullOnReadIsSecure() { assertEquals(Verdict.SECURE, read(r(200, "null"), false)); }
    @Test public void emptyBodyOnReadIsSecure() { assertEquals(Verdict.SECURE, read(r(200, ""), false)); }
    @Test public void whitespaceBodyOnReadIsSecure() { assertEquals(Verdict.SECURE, read(r(200, "  \n "), false)); }
    @Test public void spacedEmptyArrayOnReadIsSecure() { assertEquals(Verdict.SECURE, read(r(200, "[ ]"), false)); }
    @Test public void emptyArrayOnReadAnonIsSecure() { assertEquals(Verdict.SECURE, read(r(200, "[]"), true)); }

    @Test public void emptyArrayOnWriteIsReview() { assertEquals(Verdict.REVIEW, write(r(200, "[]"))); }
    @Test public void emptyObjectOnWriteIsReview() { assertEquals(Verdict.REVIEW, write(r(200, "{}"))); }
    @Test public void nullOnWriteIsReview() { assertEquals(Verdict.REVIEW, write(r(200, "null"))); }
    @Test public void noContent204OnWriteIsReview() { assertEquals(Verdict.REVIEW, write(r(204, ""))); }
    @Test public void noContent204OnReadIsSecure() { assertEquals(Verdict.SECURE, read(r(204, ""), false)); }

    @Test public void identicalBodyAsUserIsVulnerable() {
        assertEquals(Verdict.VULNERABLE, read(r(200, "[{\"id\":1}]"), false));
    }

    @Test public void identicalBodyAsAnonIsCritical() {
        assertEquals(Verdict.CRITICAL, read(r(200, "[{\"id\":1}]"), true));
    }

    @Test public void identicalBodyIgnoresWhitespace() {
        HttpResponse owner = r(200, "[{\"id\":1,\"name\":\"a b\"}]");
        HttpResponse replay = r(200, "[\n  {\n    \"id\": 1,\n \"name\":\"a b\"\n  }\n]");
        assertEquals(Verdict.VULNERABLE, c.compare(owner, replay, false, false, true, false));
    }

    @Test public void identicalBodyOnWriteIsStillALeak() {
        assertEquals(Verdict.VULNERABLE, write(r(200, "[{\"id\":1}]")));
    }

    @Test public void otherRowsMatchedByIdAreTheReplayersOwnAndSecure() {
        assertEquals(Verdict.SECURE, read(r(200, "[{\"id\":2}]"), false));
    }

    @Test public void differentNonRowBodyIsReview() {
        assertEquals(Verdict.REVIEW, c.compare(r(200, "42"), r(200, "43"), false, false, true, false));
    }

    @Test public void differentNonEmptyBodyAnonIsReview() {
        assertEquals(Verdict.REVIEW, read(r(200, "[{\"id\":2}]"), true));
    }

    @Test public void ownerNot2xxAndReplayNonEmptyIsReview() {
        assertEquals(Verdict.REVIEW,
                c.compare(r(403, "[{\"id\":1}]"), r(200, "[{\"id\":1}]"), false, false, true, false));
    }

    @Test public void ownerNullAndReplayNonEmptyIsReview() {
        assertEquals(Verdict.REVIEW, c.compare(null, r(200, "[{\"id\":1}]"), true, false, true, false));
    }

    @Test public void ownerEmptyAndReplayEmptyIsSecureNotLeak() {
        assertEquals(Verdict.SECURE, c.compare(r(200, "[]"), r(200, "[]"), true, false, true, false));
    }

    // ---- storage objects ---------------------------------------------------------------

    private Verdict storage(byte[] owner, int replaySc, byte[] replay, boolean anon) {
        return c.compare(Fakes.response(200, owner), Fakes.response(replaySc, replay), anon, true, true, false);
    }

    @Test public void storageIdenticalBytesAsUserIsLeak() {
        byte[] b = {1, 2, 3, (byte) 0xff};
        assertEquals(Verdict.VULNERABLE, storage(b, 200, b.clone(), false));
    }

    @Test public void storageIdenticalBytesAsAnonIsCritical() {
        byte[] b = "secret file".getBytes(StandardCharsets.UTF_8);
        assertEquals(Verdict.CRITICAL, storage(b, 200, b.clone(), true));
    }

    @Test public void storageEmpty2xxIsReview() {
        assertEquals(Verdict.REVIEW, storage(new byte[]{1, 2}, 200, new byte[0], false));
    }

    @Test public void storageEmptyBodyBothSidesIsReview() {
        assertEquals(Verdict.REVIEW, storage(new byte[0], 200, new byte[0], true));
    }

    @Test public void storageDifferentBytesIsReview() {
        assertEquals(Verdict.REVIEW, storage(new byte[]{1, 2}, 200, new byte[]{1, 3}, false));
    }

    @Test public void storageBytesAreNotWhitespaceNormalised() {
        assertEquals(Verdict.REVIEW, storage("a b".getBytes(), 200, "ab".getBytes(), false));
    }

    @Test public void storageOwnerNot2xxWithBytesIsReview() {
        assertEquals(Verdict.REVIEW, c.compare(Fakes.response(404, new byte[]{1}), Fakes.response(200, new byte[]{1}),
                false, true, true, false));
    }

    @Test public void storage404IsSecure() {
        assertEquals(Verdict.SECURE, storage(new byte[]{1}, 404, new byte[0], false));
    }

    @Test public void storageEmptyJsonArrayIsNotTreatedAsRlsEmptyButReview() {
        // content "[]" is real object content: byte-identical would be a leak, different is REVIEW
        assertEquals(Verdict.REVIEW, storage(new byte[]{1}, 200, "[]".getBytes(), false));
    }

    // ---- HEAD / Content-Range --------------------------------------------------------------

    private Verdict head(HttpResponse owner, HttpResponse replay, boolean anon) {
        return c.compare(owner, replay, anon, false, true, true);
    }

    private static HttpResponse hr(String range) { return Fakes.headResponse(200, range); }

    @Test public void contentRangeTotalParses() { assertEquals(573, ResponseComparator.contentRangeTotal(hr("0-24/573"))); }
    @Test public void contentRangeTotalStarSlashZero() { assertEquals(0, ResponseComparator.contentRangeTotal(hr("*/0"))); }
    @Test public void contentRangeTotalUnknownIsMinusOne() { assertEquals(-1, ResponseComparator.contentRangeTotal(hr("0-24/*"))); }
    @Test public void contentRangeTotalMissingHeaderIsMinusOne() { assertEquals(-1, ResponseComparator.contentRangeTotal(hr(null))); }
    @Test public void contentRangeTotalNullResponseIsMinusOne() { assertEquals(-1, ResponseComparator.contentRangeTotal(null)); }
    @Test public void contentRangeTotalGarbageIsMinusOne() { assertEquals(-1, ResponseComparator.contentRangeTotal(hr("nonsense"))); }

    @Test public void headStarZeroIsSecure() { assertEquals(Verdict.SECURE, head(hr("0-24/573"), hr("*/0"), false)); }
    @Test public void headZeroDashZeroSlashZeroIsSecure() { assertEquals(Verdict.SECURE, head(hr("0-24/573"), hr("0-0/0"), false)); }
    @Test public void headZeroTotalAnonIsSecure() { assertEquals(Verdict.SECURE, head(hr("0-24/573"), hr("*/0"), true)); }
    @Test public void headZeroTotalIsSecureEvenWhenOwnerAlsoZero() { assertEquals(Verdict.SECURE, head(hr("*/0"), hr("*/0"), true)); }

    @Test public void headNoContentRangeIsReview() { assertEquals(Verdict.REVIEW, head(hr("0-24/573"), hr(null), false)); }
    @Test public void headUnknownTotalIsReview() { assertEquals(Verdict.REVIEW, head(hr("0-24/573"), hr("0-24/*"), false)); }
    @Test public void headUnknownTotalAnonIsReview() { assertEquals(Verdict.REVIEW, head(hr("0-24/573"), hr("0-24/*"), true)); }

    @Test public void headAnonSameNonZeroTotalIsCritical() {
        assertEquals(Verdict.CRITICAL, head(hr("0-24/573"), hr("0-24/573"), true));
    }

    @Test public void headAnonSameTotalDifferentRangeIsCritical() {
        assertEquals(Verdict.CRITICAL, head(hr("0-24/573"), hr("0-9/573"), true));
    }

    @Test public void headUserSameNonZeroTotalIsReview() {
        assertEquals(Verdict.REVIEW, head(hr("0-24/573"), hr("0-24/573"), false));
    }

    @Test public void headUserDifferentNonZeroTotalIsReview() {
        assertEquals(Verdict.REVIEW, head(hr("0-24/573"), hr("0-4/5"), false));
    }

    @Test public void headAnonDifferentNonZeroTotalIsReview() {
        assertEquals(Verdict.REVIEW, head(hr("0-24/573"), hr("0-4/5"), true));
    }

    @Test public void headAnonSameTotalButOwnerFailedIsReview() {
        assertEquals(Verdict.REVIEW, head(Fakes.headResponse(403, "0-24/573"), hr("0-24/573"), true));
    }

    @Test public void head404IsSecure() { assertEquals(Verdict.SECURE, head(hr("0-24/573"), Fakes.headResponse(404, null), false)); }
    @Test public void head401IsSecure() { assertEquals(Verdict.SECURE, head(hr("0-24/573"), Fakes.headResponse(401, null), true)); }
    @Test public void head500IsError() { assertEquals(Verdict.ERROR, head(hr("0-24/573"), Fakes.headResponse(500, null), true)); }

    @Test public void headStorageObjectUsesByteRulesNotContentRange() {
        // storageObject=true wins over the head flag: empty 2xx is REVIEW, not SECURE for */0
        assertEquals(Verdict.REVIEW, c.compare(hr("0-24/573"), hr("*/0"), false, true, true, true));
    }

    // ---- row by row --------------------------------------------------------

    private static final String OWNER5 = "[{\"id\":1,\"t\":\"a\"},{\"id\":2,\"t\":\"b\"},{\"id\":3,\"t\":\"c\"},"
            + "{\"id\":4,\"t\":\"d\"},{\"id\":5,\"t\":\"e\"}]";

    private ResponseComparator.Outcome rows(String replay, boolean anon, boolean safe, int pageLimit) {
        return c.judge(r(200, OWNER5), r(200, replay), anon, false, safe, false, true, pageLimit);
    }

    @Test public void oneOwnerRowAmongOthersIsALeak() {
        ResponseComparator.Outcome o = rows("[{\"id\":9,\"t\":\"z\"},{\"t\":\"c\",\"id\":3}]", false, true, Integer.MAX_VALUE);
        assertEquals(Verdict.VULNERABLE, o.verdict);
        assertEquals(1, o.rows.sharedExact);
        assertEquals(1, o.rows.otherOnly.size());
    }

    @Test public void oneOwnerRowForAnonIsCritical() {
        assertEquals(Verdict.CRITICAL, rows("[{\"id\":3,\"t\":\"c\"}]", true, true, Integer.MAX_VALUE).verdict);
    }

    @Test public void aSupersetOfTheOwnersRowsIsALeak() {
        String more = OWNER5.substring(0, OWNER5.length() - 1) + ",{\"id\":6,\"t\":\"f\"}]";
        assertEquals(Verdict.VULNERABLE, rows(more, false, true, Integer.MAX_VALUE).verdict);
    }

    @Test public void sameIdWithOtherContentIsReview() {
        assertEquals(Verdict.REVIEW, rows("[{\"id\":3,\"t\":\"changed\"}]", false, true, Integer.MAX_VALUE).verdict);
    }

    @Test public void noSharedRowsForAnonIsReview() {
        assertEquals(Verdict.REVIEW, rows("[{\"id\":9,\"t\":\"z\"}]", true, true, Integer.MAX_VALUE).verdict);
    }

    @Test public void noSharedRowsOnAWriteIsReview() {
        assertEquals(Verdict.REVIEW, rows("[{\"id\":9,\"t\":\"z\"}]", false, false, Integer.MAX_VALUE).verdict);
    }

    @Test public void noSharedRowsWithoutAnIdIsReview() {
        assertEquals(Verdict.REVIEW, c.judge(r(200, "[{\"t\":\"a\"}]"), r(200, "[{\"t\":\"b\"}]"),
                false, false, true, false, true, Integer.MAX_VALUE).verdict);
    }

    @Test public void noSharedRowsOnAFullPageIsReview() {
        ResponseComparator.Outcome o = rows("[{\"id\":8,\"t\":\"y\"},{\"id\":9,\"t\":\"z\"}]", false, true, 2);
        assertEquals(Verdict.REVIEW, o.verdict);
        assertTrue(o.truncated);
    }

    @Test public void noSharedRowsBelowTheLimitIsSecure() {
        assertEquals(Verdict.SECURE, rows("[{\"id\":8,\"t\":\"y\"},{\"id\":9,\"t\":\"z\"}]", false, true, 3).verdict);
    }

    @Test public void noSharedRowsAtAnOffsetIsReview() {
        assertEquals(Verdict.REVIEW, rows("[{\"id\":9,\"t\":\"z\"}]", false, true, 0).verdict);
    }

    @Test public void aThousandRowsIsTreatedAsAFullPage() {
        StringBuilder b = new StringBuilder("[");
        for (int i = 100; i < 1100; i++) b.append(i == 100 ? "" : ",").append("{\"id\":").append(i).append('}');
        assertEquals(Verdict.REVIEW, rows(b.append(']').toString(), false, true, Integer.MAX_VALUE).verdict);
    }

    @Test public void aSingleObjectIsComparedAsOneRow() {
        assertEquals(Verdict.VULNERABLE, c.compare(r(200, "{\"id\":1,\"a\":2}"), r(200, "{\"a\":2,\"id\":1}"),
                false, false, true, false));
    }

    @Test public void identicalBodiesNeedNoRowDetail() {
        assertNull(rows(OWNER5, false, true, Integer.MAX_VALUE).rows);
    }

    @Test public void rowExplanationsNameTheCounts() {
        ResponseComparator.Outcome o = rows("[{\"id\":9,\"t\":\"z\"},{\"id\":3,\"t\":\"c\"}]", false, true, Integer.MAX_VALUE);
        String text = Explainer.rowOutcome(o.verdict, o, false, true);
        assertTrue(text, text.contains("1 of the owner's 5 rows unchanged"));
        assertTrue(text, text.contains("among 2 rows"));
    }

    // ---- review fixes ------------------------------------------------------

    @Test public void theSameContentUnderAnotherIdIsNotSecure() {
        // id is generated per response (an alias, a view): it does not identify the content.
        ResponseComparator.Outcome o = c.judge(r(200, "[{\"id\":\"req-a\",\"secret\":\"s3cr3t\"}]"),
                r(200, "[{\"id\":\"req-b\",\"secret\":\"s3cr3t\"}]"), false, false, true, false, true, Integer.MAX_VALUE);
        assertEquals(Verdict.REVIEW, o.verdict);
        assertTrue(o.sameContentOtherId);
    }

    @Test public void aNumericTotalAboveTheRowsMeansThePageWasCut() {
        ResponseComparator.Outcome o = c.judge(r(200, OWNER5), Fakes.response(206, "[{\"id\":9,\"t\":\"z\"}]", "Content-Range", "0-0/40"),
                false, false, true, false, true, Integer.MAX_VALUE);
        assertEquals(Verdict.REVIEW, o.verdict);
        assertTrue(o.truncated);
    }

    private static final String BOB = "22222222-2222-2222-2222-222222222222";

    @Test public void sharedRowsThatNameTheReplayerAreReview() {
        String owner = "[{\"id\":1,\"to\":\"" + BOB + "\"},{\"id\":2,\"to\":\"x\"}]";
        ResponseComparator.Outcome o = c.judge(r(200, owner), r(200, "[{\"id\":1,\"to\":\"" + BOB + "\"},{\"id\":7,\"to\":\"y\"}]"),
                false, false, true, false, true, Integer.MAX_VALUE, BOB);
        assertEquals(Verdict.REVIEW, o.verdict);
        assertEquals("to", o.sharedVia);
    }

    @Test public void aSharedRowThatDoesNotNameTheReplayerIsStillALeak() {
        String owner = "[{\"id\":1,\"to\":\"" + BOB + "\"},{\"id\":2,\"to\":\"x\"}]";
        assertEquals(Verdict.VULNERABLE, c.judge(r(200, owner), r(200, "[{\"id\":1,\"to\":\"" + BOB + "\"},{\"id\":2,\"to\":\"x\"},{\"id\":7}]"),
                false, false, true, false, true, Integer.MAX_VALUE, BOB).verdict);
    }

    @Test public void identicalBodiesWhoseRowsAllNameTheReplayerAreReview() {
        String body = "[{\"id\":1,\"to\":\"" + BOB + "\"}]";
        assertEquals(Verdict.REVIEW, c.judge(r(200, body), r(200, body), false, false, true, false, true, Integer.MAX_VALUE, BOB).verdict);
        assertEquals(Verdict.VULNERABLE, c.judge(r(200, body), r(200, body), false, false, true, false, true, Integer.MAX_VALUE, "someone").verdict);
    }

    @Test public void anonIsNeverExcusedByAUserId() {
        String body = "[{\"id\":1,\"to\":\"" + BOB + "\"}]";
        assertEquals(Verdict.CRITICAL, c.judge(r(200, body), r(200, body), true, false, true, false, true, Integer.MAX_VALUE, BOB).verdict);
    }

    @Test public void aHugeNumberDoesNotStallTheComparison() {
        String big = "1" + "0".repeat(200_000);
        long t = System.currentTimeMillis();
        c.compare(r(200, "[{\"id\":1,\"n\":" + big + "}]"), r(200, "[{\"id\":2,\"n\":" + big + "}]"), false, false, true, false);
        assertTrue(System.currentTimeMillis() - t < 2000);
    }

    @Test public void tooManyRowsAreNotComparedRowByRow() {
        StringBuilder a = new StringBuilder("["), b = new StringBuilder("[");
        for (int i = 0; i <= RowComparison.MAX_ROWS; i++) {
            a.append(i == 0 ? "" : ",").append("{\"id\":").append(i).append('}');
            b.append(i == 0 ? "" : ",").append("{\"id\":").append(i + 100000).append('}');
        }
        assertEquals(Verdict.REVIEW, c.compare(r(200, a.append(']').toString()), r(200, b.append(']').toString()), false, false, true, false));
    }
}
