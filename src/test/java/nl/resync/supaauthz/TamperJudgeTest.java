package nl.resync.supaauthz;

import org.junit.Test;

import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.Assert.*;

public class TamperJudgeTest {

    private static final String ME = "11111111-1111-1111-1111-111111111111";
    private static final String BOB = "22222222-2222-2222-2222-222222222222";

    private static String row(int id, String user) {
        return "{\"id\":" + id + ",\"user_id\":" + (user == null ? "null" : "\"" + user + "\"") + ",\"t\":\"x" + id + "\"}";
    }

    private static TamperJudge.Result noFilters(String owner, String tampered, Map<String, String> eq) {
        return TamperJudge.noFilters(owner, tampered, ME, List.of(BOB), eq, 100);
    }

    // ---- filters removed ---------------------------------------------------

    @Test public void theSameRowsWithoutFiltersIsSecure() {
        String body = "[" + row(1, ME) + "]";
        assertEquals(Verdict.SECURE, noFilters(body, body, Map.of("user_id", ME)).verdict);
    }

    @Test public void fewerRowsWithoutFiltersIsSecure() {
        assertEquals(Verdict.SECURE, noFilters("[" + row(1, ME) + "," + row(2, ME) + "]", "[" + row(1, ME) + "]", Map.of()).verdict);
    }

    @Test public void rowsOfAnotherUserByTheRemovedFilterAreVulnerable() {
        TamperJudge.Result r = noFilters("[" + row(1, ME) + "]", "[" + row(1, ME) + "," + row(2, BOB) + "," + row(3, "someone-else") + "]",
                Map.of("user_id", ME));
        assertEquals(Verdict.VULNERABLE, r.verdict);
        assertTrue(r.text, r.text.contains("2 rows the app's query did not return, 2 of them belonging to other users"));
        assertTrue(r.text, r.text.contains("user_id"));
    }

    @Test public void theUserColumnIsFoundFromTheAppsOwnRowsToo() {
        // The app filtered on status, not on the user: every row it got still carries this user's id.
        TamperJudge.Result r = noFilters("[" + row(1, ME) + "," + row(2, ME) + "]", "[" + row(1, ME) + "," + row(9, "stranger") + "]",
                Map.of("status", "open"));
        assertEquals(Verdict.VULNERABLE, r.verdict);
    }

    @Test public void theUserColumnIsFoundWhenTheAppsQueryReturnedNothing() {
        assertEquals(Verdict.VULNERABLE, noFilters("[]", "[" + row(2, BOB) + "]", Map.of("user_id", ME)).verdict);
    }

    @Test public void moreOfTheUsersOwnRowsIsSecure() {
        TamperJudge.Result r = noFilters("[" + row(1, ME) + "]", "[" + row(1, ME) + "," + row(2, ME) + "]", Map.of("status", "open"));
        assertEquals(Verdict.SECURE, r.verdict);
        assertTrue(r.text, r.text.contains("all of them this user's own"));
    }

    @Test public void extraRowsWithoutAUserInTheUserColumnAreReview() {
        assertEquals(Verdict.REVIEW, noFilters("[" + row(1, ME) + "]", "[" + row(1, ME) + "," + row(2, null) + "]", Map.of()).verdict);
    }

    @Test public void extraRowsWithoutAnyUserColumnAreReview() {
        TamperJudge.Result r = noFilters("[{\"id\":1,\"t\":\"a\"}]", "[{\"id\":1,\"t\":\"a\"},{\"id\":2,\"t\":\"b\"}]", Map.of("t", "a"));
        assertEquals(Verdict.REVIEW, r.verdict);
        assertTrue(r.text, r.text.contains("no column ties rows to a user"));
    }

    @Test public void withoutAUserColumnARowNamingAKnownIdentityIsVulnerable() {
        TamperJudge.Result r = noFilters("[{\"id\":1,\"t\":\"a\"}]",
                "[{\"id\":1,\"t\":\"a\"},{\"id\":2,\"author\":\"" + BOB + "\"}]", Map.of());
        assertEquals(Verdict.VULNERABLE, r.verdict);
        assertTrue(r.text, r.text.contains("author"));
    }

    @Test public void aRowNamingBothUsersIsNotCalledForeign() {
        TamperJudge.Result r = noFilters("[{\"id\":1,\"t\":\"a\"}]",
                "[{\"id\":2,\"from\":\"" + BOB + "\",\"to\":\"" + ME + "\"}]", Map.of());
        assertEquals(Verdict.REVIEW, r.verdict);
    }

    @Test public void userIdsAreComparedWithoutCase() {
        assertEquals(Verdict.SECURE, noFilters("[" + row(1, ME) + "]", "[" + row(1, ME) + "," + row(2, ME.toUpperCase()) + "]",
                Map.of("user_id", ME)).verdict);
    }

    @Test public void aBodyThatIsNotRowsIsInfo() {
        assertEquals(Verdict.INFO, noFilters("[" + row(1, ME) + "]", "id,user_id\n1,x", Map.of()).verdict);
        assertEquals(Verdict.INFO, TamperJudge.selectAll("[" + row(1, ME) + "]", "not json", Set.of()).verdict);
    }

    // ---- select=* ----------------------------------------------------------

    @Test public void noNewColumnsIsSecure() {
        assertEquals(Verdict.SECURE, TamperJudge.selectAll("[{\"id\":1,\"name\":\"a\"}]", "[{\"id\":1,\"name\":\"a\"}]", Set.of("id", "name")).verdict);
    }

    @Test public void harmlessNewColumnsAreInfo() {
        TamperJudge.Result r = TamperJudge.selectAll("[{\"id\":1}]", "[{\"id\":1,\"created_at\":\"x\",\"title\":\"t\"}]", Set.of("id"));
        assertEquals(Verdict.INFO, r.verdict);
        assertTrue(r.text, r.text.contains("2 columns the app does not ask for: created_at, title"));
    }

    @Test public void sensitiveNewColumnsAreReview() {
        TamperJudge.Result r = TamperJudge.selectAll("[{\"id\":1}]", "[{\"id\":1,\"title\":\"t\",\"password_hash\":\"x\"}]", Set.of("id"));
        assertEquals(Verdict.REVIEW, r.verdict);
        assertTrue(r.text, r.text.contains("These look sensitive: password_hash"));
    }

    @Test public void aRenamedColumnIsNotNew() {
        // select=name:full_name gives "name" in the app's response and "full_name" under select=*.
        assertEquals(Verdict.SECURE, TamperJudge.selectAll("[{\"name\":\"a\"}]", "[{\"full_name\":\"a\"}]", Set.of("full_name")).verdict);
    }

    @Test public void noRowsMeansNoColumnsToJudge() {
        assertEquals(Verdict.INFO, TamperJudge.selectAll("[{\"id\":1}]", "[]", Set.of("id")).verdict);
    }

    @Test public void aLongColumnListIsCut() {
        StringBuilder b = new StringBuilder("[{\"id\":1");
        for (int i = 0; i < 20; i++) b.append(",\"c").append(i).append("\":1");
        TamperJudge.Result r = TamperJudge.selectAll("[{\"id\":1}]", b.append("}]").toString(), Set.of("id"));
        assertTrue(r.text, r.text.contains("and 8 more"));
    }

    // ---- review fixes ------------------------------------------------------

    @Test public void aFullPageOfOwnRowsProvesNothing() {
        String two = "[" + row(1, ME) + "," + row(2, ME) + "]";
        assertEquals(Verdict.REVIEW, TamperJudge.noFilters(two, two, ME, List.of(BOB), Map.of("user_id", ME), 2).verdict);
        assertEquals(Verdict.REVIEW, TamperJudge.noFilters("[" + row(1, ME) + "]", two, ME, List.of(BOB), Map.of("user_id", ME), 2).verdict);
        assertEquals(Verdict.SECURE, TamperJudge.noFilters(two, two, ME, List.of(BOB), Map.of("user_id", ME), 3).verdict);
    }

    @Test public void aForeignRowOnAFullPageIsStillVulnerable() {
        assertEquals(Verdict.VULNERABLE, TamperJudge.noFilters("[" + row(1, ME) + "]", "[" + row(1, ME) + "," + row(2, BOB) + "]",
                ME, List.of(BOB), Map.of("user_id", ME), 2).verdict);
    }

    @Test public void aMessageThisUserSentIsNotAnotherUsersRow() {
        // The app asked for the inbox (recipient = me). Without the filter the sent messages come back too.
        String inbox = "[{\"id\":1,\"sender_id\":\"" + BOB + "\",\"recipient_id\":\"" + ME + "\"}]";
        String all = "[{\"id\":1,\"sender_id\":\"" + BOB + "\",\"recipient_id\":\"" + ME + "\"},"
                + "{\"id\":2,\"sender_id\":\"" + ME + "\",\"recipient_id\":\"" + BOB + "\"}]";
        assertEquals(Verdict.REVIEW, noFilters(inbox, all, Map.of("recipient_id", ME)).verdict);
    }
}
