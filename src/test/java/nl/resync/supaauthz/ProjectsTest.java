package nl.resync.supaauthz;

import org.junit.Test;

import java.util.Arrays;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.Assert.*;

public class ProjectsTest {

    private final Projects p = new Projects();

    @Test public void firstHostWithUserSessionBecomesActive() {
        assertTrue(p.observe("a.supabase.co", true, false));
        assertTrue(p.isActive("a.supabase.co"));
    }

    @Test public void secondHostStaysIgnoredEvenWithUserSession() {
        p.observe("a.supabase.co", true, false);
        assertFalse(p.observe("b.supabase.co", true, false));
        assertFalse(p.isActive("b.supabase.co"));
        assertEquals(Arrays.asList("a.supabase.co"), p.active());
        assertEquals(Arrays.asList("b.supabase.co"), p.ignored());
    }

    @Test public void hostInBurpScopeBecomesActiveRegardless() {
        p.observe("a.supabase.co", true, false);
        assertTrue(p.observe("b.supabase.co", false, true));
        assertTrue(p.isActive("b.supabase.co"));
        assertEquals(2, p.active().size());
    }

    @Test public void inScopeHostWithoutUserSessionIsActive() {
        assertTrue(p.observe("a.supabase.co", false, true));
    }

    @Test public void hostWithoutSessionAndNotInScopeIsOnlySeen() {
        assertFalse(p.observe("a.supabase.co", false, false));
        assertFalse(p.isActive("a.supabase.co"));
        assertEquals(Arrays.asList("a.supabase.co"), p.all());
        assertEquals(Arrays.asList("a.supabase.co"), p.ignored());
        assertTrue(p.active().isEmpty());
    }

    @Test public void seenHostBecomesActiveLaterWhenUserSessionAppearsAndNoneActive() {
        p.observe("a.supabase.co", false, false);
        assertTrue(p.observe("a.supabase.co", true, false));
    }

    @Test public void seenHostDoesNotBecomeActiveWhenAnotherHostIsActive() {
        p.observe("a.supabase.co", true, false);
        p.observe("b.supabase.co", false, false);
        assertFalse(p.observe("b.supabase.co", true, false));
    }

    @Test public void activeHostStaysActiveOnLaterObserve() {
        p.observe("a.supabase.co", true, false);
        assertTrue(p.observe("a.supabase.co", false, false));
    }

    @Test public void setActiveFalseSticksAgainstUserSession() {
        p.observe("a.supabase.co", true, false);
        p.setActive("a.supabase.co", false);
        assertFalse(p.isActive("a.supabase.co"));
        assertFalse(p.observe("a.supabase.co", true, false));
        assertFalse(p.isActive("a.supabase.co"));
    }

    @Test public void setActiveFalseSticksEvenInBurpScope() {
        p.observe("a.supabase.co", true, false);
        p.setActive("a.supabase.co", false);
        assertFalse(p.observe("a.supabase.co", true, true));
        assertFalse(p.isActive("a.supabase.co"));
    }

    @Test public void setActiveFalseOnUnknownHostSticks() {
        p.setActive("a.supabase.co", false);
        assertFalse(p.observe("a.supabase.co", true, true));
    }

    @Test public void setActiveTrueActivatesUnseenHost() {
        p.setActive("a.supabase.co", true);
        assertTrue(p.isActive("a.supabase.co"));
    }

    @Test public void setActiveTrueReenablesDisabledHost() {
        p.setActive("a.supabase.co", false);
        p.setActive("a.supabase.co", true);
        assertTrue(p.isActive("a.supabase.co"));
        assertTrue(p.observe("a.supabase.co", false, false));
    }

    @Test public void manualActiveHostCountsAsActiveForFirstHostRule() {
        p.setActive("a.supabase.co", true);
        assertFalse(p.observe("b.supabase.co", true, false));
    }

    @Test public void afterAChoiceByHandAUserSessionAloneActivatesNothing() {
        p.setActive("a.supabase.co", false);
        assertFalse(p.observe("b.supabase.co", true, false));
        assertTrue(p.ignored().contains("b.supabase.co"));
    }

    @Test public void afterAChoiceByHandBurpScopeStillActivates() {
        p.setActive("a.supabase.co", false);
        assertTrue(p.observe("b.supabase.co", false, true));
    }

    @Test public void choiceByHandSurvivesSaveAndLoad() {
        p.setActive("a.supabase.co", false);
        Projects q = new Projects();
        q.load(p.serialise());
        assertFalse(q.observe("b.supabase.co", true, false));
        assertFalse(q.all().contains("*"));
    }

    @Test public void parseHostInputAcceptsHostPortAndUrl() {
        assertEquals("db.example.com", Projects.parseHostInput(" DB.Example.com "));
        assertEquals("127.0.0.1:54321", Projects.parseHostInput("127.0.0.1:54321"));
        assertEquals("db.example.com", Projects.parseHostInput("https://db.example.com/rest/v1/"));
        assertEquals("db.example.com", Projects.parseHostInput("https://db.example.com:443"));
        assertEquals("db.example.com:8443", Projects.parseHostInput("https://db.example.com:8443/x?y=1"));
        assertEquals("localhost:8000", Projects.parseHostInput("http://localhost:8000"));
        assertEquals("localhost", Projects.parseHostInput("http://localhost:80/"));
        assertEquals("", Projects.parseHostInput("   "));
    }

    @Test public void hostMatchingIsCaseInsensitive() {
        p.observe("A.Supabase.CO", true, false);
        assertTrue(p.isActive("a.supabase.co"));
        assertTrue(p.isActive("A.SUPABASE.CO"));
        assertEquals(Arrays.asList("a.supabase.co"), p.all());
    }

    @Test public void caseVariantObservedAgainIsTheSameHost() {
        p.observe("a.supabase.co", true, false);
        assertTrue(p.observe("A.SUPABASE.CO", false, false));
        assertEquals(1, p.all().size());
    }

    @Test public void setActiveIsCaseInsensitive() {
        p.observe("a.supabase.co", true, false);
        p.setActive("A.SUPABASE.CO", false);
        assertFalse(p.isActive("a.supabase.co"));
    }

    @Test public void emptyOrNullHostIsIgnored() {
        assertFalse(p.observe("", true, true));
        assertFalse(p.observe(null, true, true));
        assertFalse(p.observe("   ", true, true));
        assertTrue(p.all().isEmpty());
        assertFalse(p.isActive(null));
    }

    @Test public void hostsKeepFirstSeenOrder() {
        p.observe("c.supabase.co", false, false);
        p.observe("a.supabase.co", false, false);
        p.observe("b.supabase.co", false, false);
        assertEquals(Arrays.asList("c.supabase.co", "a.supabase.co", "b.supabase.co"), p.all());
    }

    @Test public void listenersAreNotifiedOnChange() {
        AtomicInteger n = new AtomicInteger();
        p.addListener(n::incrementAndGet);
        p.observe("a.supabase.co", true, false);
        assertEquals(1, n.get());
        p.observe("a.supabase.co", true, false);   // no change
        assertEquals(1, n.get());
        p.setActive("a.supabase.co", false);
        assertEquals(2, n.get());
        p.setActive("a.supabase.co", false);       // no change
        assertEquals(2, n.get());
    }

    // ---- persistence -----------------------------------------------------------------------------

    @Test public void serialiseKeepsActiveAndDisabledAndDropsSeen() {
        p.observe("a.supabase.co", true, false);      // ACTIVE
        p.observe("seen.supabase.co", false, false);  // SEEN
        p.setActive("off.supabase.co", false);        // DISABLED
        List<String> s = p.serialise();
        assertEquals(3, s.size());
        assertTrue(s.contains("a.supabase.co\tA"));
        assertTrue(s.contains("off.supabase.co\tD"));
        assertTrue(s.contains("*\tM")); // the tester chose by hand
    }

    @Test public void roundTripKeepsActiveAndDisabled() {
        p.observe("a.supabase.co", true, false);
        p.observe("seen.supabase.co", false, false);
        p.setActive("off.supabase.co", false);

        Projects q = new Projects();
        q.load(p.serialise());

        assertTrue(q.isActive("a.supabase.co"));
        assertFalse(q.isActive("off.supabase.co"));
        assertFalse(q.observe("off.supabase.co", true, true));   // still disabled
        assertFalse(q.all().contains("seen.supabase.co"));
        assertEquals(Arrays.asList("a.supabase.co"), q.active());
        assertTrue(q.ignored().contains("off.supabase.co"));
    }

    @Test public void loadedActiveHostBlocksFirstHostRuleForOthers() {
        Projects q = new Projects();
        q.load(Arrays.asList("a.supabase.co\tA"));
        assertFalse(q.observe("b.supabase.co", true, false));
    }

    @Test public void loadSkipsMalformedLines() {
        Projects q = new Projects();
        q.load(Arrays.asList(null, "", "nohost", "x.supabase.co\tZ", "\tA", "ok.supabase.co\tA"));
        assertEquals(Arrays.asList("ok.supabase.co"), q.all());
    }

    @Test public void loadNullIsHarmless() {
        p.load(null);
        assertTrue(p.all().isEmpty());
    }

    @Test public void loadDoesNotNotifyListeners() {
        AtomicInteger n = new AtomicInteger();
        p.addListener(n::incrementAndGet);
        p.load(Arrays.asList("a.supabase.co\tA"));
        assertEquals(0, n.get());
    }

    @Test public void loadNormalisesHostCase() {
        p.load(Arrays.asList("A.Supabase.Co\tA"));
        assertTrue(p.isActive("a.supabase.co"));
    }
}
