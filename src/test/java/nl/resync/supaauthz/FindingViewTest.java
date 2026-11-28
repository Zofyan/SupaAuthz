package nl.resync.supaauthz;

import org.junit.Before;
import org.junit.Test;

import java.util.HashMap;
import java.util.Map;

import static org.junit.Assert.*;

/** What marking a resource as intended public or shared within org does to the findings shown. */
public class FindingViewTest {

    private PublicResources pub;
    private AccessPolicy policy;
    private FindingView view;
    private final Map<String, Identity> ids = new HashMap<>();

    @Before
    public void setUp() {
        pub = new PublicResources();
        policy = new AccessPolicy();
        view = new FindingView(pub, policy, ids::get);
        ids.put("a", Fakes.identity("a", "Identity 1", "authenticated"));
        ids.put("b", Fakes.identity("b", "Identity 2", "authenticated"));
        ids.put("m", Fakes.identity("m", "Identity 3", "manager"));
    }

    private static Finding finding(Verdict v, String resource, String ownerSub, String replaySub, String replayedAs, int replayStatus) {
        return new Finding("GET", "/rest/v1/notes", "owner", replayedAs, "roles", "Same role", "explained", v,
                200, replayStatus, 10, 10, null, null, resource, ownerSub, replaySub, "table:notes", "GET notes", true);
    }

    private static Finding leak(Verdict v) {
        return finding(v, "table:notes", "a", v == Verdict.CRITICAL ? null : "b", v == Verdict.CRITICAL ? "ANON" : "Identity 2", 200);
    }

    // ---- intended public ---------------------------------------------------

    @Test public void markingPublicTurnsLeaksIntoInfo() {
        Finding user = leak(Verdict.VULNERABLE), anon = leak(Verdict.CRITICAL);
        assertEquals(Verdict.VULNERABLE, view.verdict(user));
        pub.mark("table:notes");
        assertEquals(Verdict.INFO, view.verdict(user));
        assertEquals(Verdict.INFO, view.verdict(anon));
        assertTrue(view.explanation(user).startsWith("Marked as intended public (table notes), originally VULNERABLE."));
        pub.unmark("table:notes");
        assertEquals(Verdict.CRITICAL, view.verdict(anon));
    }

    @Test public void markingPublicAlsoQuietsAReviewOnAReadThatGotData() {
        Finding review = finding(Verdict.REVIEW, "table:notes", "a", "b", "Identity 2", 200);
        pub.mark("table:notes");
        assertEquals(Verdict.INFO, view.verdict(review));
        assertTrue(view.explanation(review).contains("originally REVIEW"));
    }

    @Test public void markingPublicLeavesOtherVerdictsAlone() {
        pub.mark("table:notes");
        assertEquals(Verdict.SECURE, view.verdict(finding(Verdict.SECURE, "table:notes", "a", "b", "Identity 2", 200)));
        assertEquals(Verdict.ERROR, view.verdict(finding(Verdict.ERROR, "table:notes", "a", "b", "Identity 2", 429)));
        assertEquals("a redirect is not data", Verdict.REVIEW,
                view.verdict(finding(Verdict.REVIEW, "table:notes", "a", "b", "Identity 2", 302)));
    }

    @Test public void aWriteIsNeverDowngraded() {
        // Findings on writes carry no resource.
        pub.mark("table:notes");
        assertEquals(Verdict.VULNERABLE, view.verdict(finding(Verdict.VULNERABLE, null, "a", "b", "Identity 2", 200)));
    }

    @Test public void markingPublicCoversATamperFinding() {
        pub.mark("table:notes");
        assertEquals(Verdict.INFO, view.verdict(finding(Verdict.VULNERABLE, "table:notes", "a", null, "same user, no filters", 200)));
    }

    // ---- shared within org -------------------------------------------------

    @Test public void markingSharedWithinOrgWorksWithoutAnyOtherRule() {
        Finding f = leak(Verdict.VULNERABLE);
        assertEquals(Verdict.VULNERABLE, view.verdict(f));
        policy.markOrgShared("table:notes");
        assertEquals(Verdict.EXPECTED, view.verdict(f));
        assertTrue(view.explanation(f), view.explanation(f).contains("shared within org"));
        policy.unmarkOrgShared("table:notes");
        assertEquals(Verdict.VULNERABLE, view.verdict(f));
    }

    @Test public void sharedWithinOrgAppliesToRolesNobodyRanked() {
        policy.markOrgShared("table:notes");
        assertEquals(Verdict.EXPECTED, view.verdict(finding(Verdict.VULNERABLE, "table:notes", "a", "m", "Identity 3", 200)));
    }

    @Test public void sharedWithinOrgNeverExcusesAnotherTenantOrAnon() {
        policy.markOrgShared("table:notes");
        policy.setOrg("a", "Acme");
        policy.setOrg("b", "Beta");
        assertEquals(Verdict.VULNERABLE, view.verdict(leak(Verdict.VULNERABLE)));
        assertEquals(Verdict.CRITICAL, view.verdict(leak(Verdict.CRITICAL)));
    }

    @Test public void sharedWithinOrgDoesNotExcuseARankedLowerRole() {
        policy.setRanking("authenticated < manager");
        policy.markOrgShared("table:notes");
        // The manager's data read by a plain user: escalation, shared or not.
        assertEquals(Verdict.VULNERABLE, view.verdict(finding(Verdict.VULNERABLE, "table:notes", "m", "a", "Identity 1", 200)));
    }

    @Test public void sharedWithinOrgOnlyCoversThatTable() {
        policy.markOrgShared("table:other");
        assertEquals(Verdict.VULNERABLE, view.verdict(leak(Verdict.VULNERABLE)));
    }
}
