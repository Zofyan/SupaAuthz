package nl.resync.supaauthz;

import org.junit.Before;
import org.junit.Test;

import static org.junit.Assert.*;

public class AccessPolicyTest {

    private AccessPolicy policy;
    private Identity employeeAcme, employeeAcme2, adminAcme, employeeBeta, adminBeta, globalAdmin;

    @Before
    public void setUp() {
        policy = new AccessPolicy();
        policy.setRanking("employee < admin");
        policy.setGlobalRoles("global_admin");
        employeeAcme = Fakes.identity("e1", "Emp 1", "employee");
        employeeAcme2 = Fakes.identity("e2", "Emp 2", "employee");
        adminAcme = Fakes.identity("a1", "Admin 1", "admin");
        employeeBeta = Fakes.identity("e3", "Emp 3", "employee");
        adminBeta = Fakes.identity("a2", "Admin 2", "admin");
        globalAdmin = Fakes.identity("g1", "Global 1", "global_admin");
        policy.setOrg("e1", "Acme");
        policy.setOrg("e2", "Acme");
        policy.setOrg("a1", "Acme");
        policy.setOrg("e3", "Beta");
        policy.setOrg("a2", "Beta");
        policy.setOrg("g1", "Acme");
    }

    // ---- not configured / no opinion ---------------------------------------------------------

    @Test public void unconfiguredPolicyHasNoOpinion() {
        assertNull(new AccessPolicy().decide(employeeAcme, employeeAcme2, "table:t"));
        assertFalse(new AccessPolicy().configured());
    }

    @Test public void nullIdentitiesHaveNoOpinion() {
        assertNull(policy.decide(null, employeeAcme, null));
        assertNull(policy.decide(employeeAcme, null, null));
    }

    @Test public void configuredOnceAnythingIsSet() {
        AccessPolicy p = new AccessPolicy();
        p.setOrgClaimPath("app_metadata.org_id");
        assertTrue(p.configured());
    }

    // ---- README rules table -------------------------------------------------------------------

    @Test public void replayGlobalIsExpected() {
        AccessPolicy.Decision d = policy.decide(employeeAcme, globalAdmin, "table:t");
        assertTrue(d.expected);
        assertEquals("global", d.label);
    }

    @Test public void replayGlobalIsExpectedEvenAcrossOrgs() {
        assertTrue(policy.decide(employeeBeta, globalAdmin, "table:t").expected);
    }

    @Test public void replayManualGlobalIsExpected() {
        policy.setGlobal("e2", true);
        AccessPolicy.Decision d = policy.decide(employeeAcme, employeeAcme2, "table:t");
        assertTrue(d.expected);
        assertEquals("global", d.label);
    }

    @Test public void globalOwnerToRegularIsVulnerable() {
        AccessPolicy.Decision d = policy.decide(globalAdmin, employeeAcme, "table:t");
        assertFalse(d.expected);
        assertEquals("global \u2192 regular", d.label);
    }

    @Test public void globalOwnerToRegularWinsOverMatchingOrgAndRole() {
        policy.setOrg("e1", "Acme");
        assertEquals("global \u2192 regular", policy.decide(globalAdmin, adminAcme, null).label);
    }

    @Test public void crossTenantIsVulnerable() {
        AccessPolicy.Decision d = policy.decide(employeeAcme, employeeBeta, "table:t");
        assertFalse(d.expected);
        assertEquals("cross-tenant (Acme \u2192 Beta)", d.label);
    }

    @Test public void crossTenantEvenWhenReplayHasHigherRole() {
        AccessPolicy.Decision d = policy.decide(employeeAcme, adminBeta, "table:t");
        assertFalse(d.expected);
        assertTrue(d.label, d.label.startsWith("cross-tenant"));
    }

    @Test public void higherRoleInSameOrgIsExpected() {
        AccessPolicy.Decision d = policy.decide(employeeAcme, adminAcme, "table:t");
        assertTrue(d.expected);
        assertEquals("higher role in org Acme", d.label);
    }

    @Test public void lowerRoleInSameOrgIsPrivilegeEscalation() {
        AccessPolicy.Decision d = policy.decide(adminAcme, employeeAcme, "table:t");
        assertFalse(d.expected);
        assertEquals("privilege escalation (admin \u2192 employee)", d.label);
    }

    @Test public void sameRoleSharedResourceIsExpected() {
        policy.markOrgShared("table:projects");
        AccessPolicy.Decision d = policy.decide(employeeAcme, employeeAcme2, "table:projects");
        assertTrue(d.expected);
        assertEquals("shared within org", d.label);
    }

    @Test public void sameRoleOtherResourceIsStillPeer() {
        policy.markOrgShared("table:projects");
        assertFalse(policy.decide(employeeAcme, employeeAcme2, "table:salaries").expected);
    }

    @Test public void sameRoleNullResourceIsPeer() {
        policy.markOrgShared("table:projects");
        assertFalse(policy.decide(employeeAcme, employeeAcme2, null).expected);
    }

    @Test public void sameOrgPeerIsVulnerable() {
        AccessPolicy.Decision d = policy.decide(employeeAcme, employeeAcme2, "table:t");
        assertFalse(d.expected);
        assertEquals("same-org peer (employee)", d.label);
    }

    @Test public void sharedUnmarkedBecomesPeerAgain() {
        policy.markOrgShared("table:projects");
        policy.unmarkOrgShared("table:projects");
        assertFalse(policy.decide(employeeAcme, employeeAcme2, "table:projects").expected);
    }

    @Test public void orgUnknownWhenReplayHasNoOrg() {
        policy.setOrg("e2", "");
        AccessPolicy.Decision d = policy.decide(employeeAcme, employeeAcme2, "table:t");
        assertFalse(d.expected);
        assertEquals("org unknown", d.label);
    }

    @Test public void orgUnknownWhenOwnerHasNoOrg() {
        policy.setOrg("e1", null);
        AccessPolicy.Decision d = policy.decide(employeeAcme, employeeAcme2, "table:t");
        assertFalse(d.expected);
        assertEquals("org unknown", d.label);
    }

    @Test public void orgUnknownBeatsHigherRole() {
        policy.setOrg("a1", "");
        assertEquals("org unknown", policy.decide(employeeAcme, adminAcme, null).label);
    }

    @Test public void noOrgAnywhereIsSingleTenantPeer() {
        AccessPolicy p = new AccessPolicy();
        p.setRanking("user < admin");
        Identity u1 = Fakes.identity("u1", "U1", "user");
        Identity u2 = Fakes.identity("u2", "U2", "user");
        AccessPolicy.Decision d = p.decide(u1, u2, "table:t");
        assertFalse(d.expected);
        assertEquals("same-org peer (user)", d.label);
    }

    @Test public void noOrgAnywhereHigherRoleIsExpected() {
        AccessPolicy p = new AccessPolicy();
        p.setRanking("user < admin");
        AccessPolicy.Decision d = p.decide(Fakes.identity("u1", "U1", "user"), Fakes.identity("a1", "A1", "admin"), null);
        assertTrue(d.expected);
        assertEquals("higher role", d.label);
    }

    @Test public void noOrgAnywhereEscalationLabel() {
        AccessPolicy p = new AccessPolicy();
        p.setRanking("user < admin");
        AccessPolicy.Decision d = p.decide(Fakes.identity("a1", "A1", "admin"), Fakes.identity("u1", "U1", "user"), null);
        assertFalse(d.expected);
        assertEquals("privilege escalation (admin \u2192 user)", d.label);
    }

    @Test public void roleNotRankedWhenReplayRoleUnknown() {
        Identity guest = Fakes.identity("x1", "Guest", "guest");
        policy.setOrg("x1", "Acme");
        AccessPolicy.Decision d = policy.decide(employeeAcme, guest, "table:t");
        assertFalse(d.expected);
        assertEquals("role not ranked", d.label);
    }

    @Test public void roleNotRankedWhenOwnerRoleUnknown() {
        Identity guest = Fakes.identity("x1", "Guest", "guest");
        policy.setOrg("x1", "Acme");
        assertEquals("role not ranked", policy.decide(guest, employeeAcme, "table:t").label);
    }

    @Test public void sameUnrankedRoleIsJudgedAsPeer() {
        Identity g1 = Fakes.identity("x1", "G1", "guest");
        Identity g2 = Fakes.identity("x2", "G2", "guest");
        policy.setOrg("x1", "Acme");
        policy.setOrg("x2", "Acme");
        assertEquals("same-org peer (guest)", policy.decide(g1, g2, null).label);
    }

    @Test public void sameRoleComparisonIsCaseInsensitive() {
        Identity a = Fakes.identity("x1", "A", "Employee");
        policy.setOrg("x1", "Acme");
        assertEquals("same-org peer (employee)".toLowerCase(), policy.decide(a, employeeAcme, null).label.toLowerCase());
    }

    // ---- orgs ------------------------------------------------------------------------------------

    @Test public void sharedOrgInMultiOrgListCountsAsSameOrg() {
        policy.setOrg("e1", "Acme, Beta");
        AccessPolicy.Decision d = policy.decide(employeeAcme, employeeBeta, null);
        assertEquals("same-org peer (employee)", d.label);
    }

    @Test public void orgMatchingIsCaseInsensitive() {
        policy.setOrg("e2", "ACME");
        assertEquals("same-org peer (employee)", policy.decide(employeeAcme, employeeAcme2, null).label);
    }

    @Test public void manualOrgWinsOverClaim() {
        policy.setOrgClaimPath("app_metadata.org_id");
        employeeAcme.claims = "{\"app_metadata\":{\"org_id\":\"Zed\"}}";
        assertEquals("Acme", policy.orgText(employeeAcme));
    }

    @Test public void claimOrgUsedWhenNoManualOrg() {
        policy.setOrgClaimPath("app_metadata.org_id");
        Identity x = Fakes.identity("x1", "X", "employee");
        x.claims = "{\"app_metadata\":{\"org_id\":\"Zed\"}}";
        assertEquals("Zed", policy.orgText(x));
        assertEquals("Zed", policy.claimOrg(x));
        assertNull(policy.manualOrg(x));
    }

    @Test public void claimOrgArrayGivesSeveralOrgs() {
        policy.setOrgClaimPath("orgs");
        Identity x = Fakes.identity("x1", "X", "employee");
        x.claims = "{\"orgs\":[\"acme\",\"beta\"]}";
        assertTrue(policy.orgs(x).contains("acme"));
        assertTrue(policy.orgs(x).contains("beta"));
    }

    @Test public void clearingManualOrgFallsBackToClaim() {
        policy.setOrgClaimPath("org");
        employeeAcme.claims = "{\"org\":\"FromClaim\"}";
        policy.setOrg("e1", "  ");
        assertEquals("FromClaim", policy.orgText(employeeAcme));
    }

    @Test public void crossTenantViaClaims() {
        AccessPolicy p = new AccessPolicy();
        p.setOrgClaimPath("app_metadata.org_id");
        Identity a = Fakes.identity("a", "A", "user");
        Identity b = Fakes.identity("b", "B", "user");
        a.claims = "{\"app_metadata\":{\"org_id\":\"Acme\"}}";
        b.claims = "{\"app_metadata\":{\"org_id\":\"Beta\"}}";
        assertEquals("cross-tenant (Acme \u2192 Beta)", p.decide(a, b, null).label);
    }

    // ---- multi-role ---------------------------------------------------------------------------------

    @Test public void multiRoleIdentityRanksAsItsHighestRole() {
        AccessPolicy p = new AccessPolicy();
        p.setRanking("user < admin");
        Identity multi = Fakes.identity("m", "Multi", "admin,editor");
        assertEquals(1, p.rank(multi));
    }

    @Test public void multiRoleRankIsMinusOneWhenNoRoleRanked() {
        AccessPolicy p = new AccessPolicy();
        p.setRanking("user < admin");
        assertEquals(-1, p.rank(Fakes.identity("m", "Multi", "editor,viewer")));
    }

    @Test public void multiRoleReplayOfUserDataIsExpected() {
        AccessPolicy p = new AccessPolicy();
        p.setRanking("user < admin");
        Identity user = Fakes.identity("u", "User", "user");
        Identity multi = Fakes.identity("m", "Multi", "admin,editor");
        AccessPolicy.Decision d = p.decide(user, multi, "table:t");
        assertTrue(d.label, d.expected);
        assertTrue(d.label, d.label.startsWith("higher role"));
    }

    @Test public void userReplayingMultiRoleAdminDataIsEscalation() {
        AccessPolicy p = new AccessPolicy();
        p.setRanking("user < admin");
        Identity user = Fakes.identity("u", "User", "user");
        Identity multi = Fakes.identity("m", "Multi", "admin,editor");
        AccessPolicy.Decision d = p.decide(multi, user, "table:t");
        assertFalse(d.expected);
        assertTrue(d.label, d.label.startsWith("privilege escalation"));
    }

    @Test public void multiRoleWithOnlyUnrankedRolesIsNotRanked() {
        AccessPolicy p = new AccessPolicy();
        p.setRanking("user < admin");
        AccessPolicy.Decision d = p.decide(Fakes.identity("u", "User", "user"),
                Fakes.identity("m", "Multi", "editor,viewer"), null);
        assertEquals("role not ranked", d.label);
    }

    @Test public void identityIsGlobalIfAnyOfItsRolesIsGlobal() {
        AccessPolicy p = new AccessPolicy();
        p.setGlobalRoles("global_admin");
        Identity multi = Fakes.identity("m", "Multi", "editor,global_admin");
        assertTrue(p.isGlobalByRole(multi));
        assertTrue(p.isGlobal(multi));
    }

    @Test public void multiRoleGlobalReplayIsExpected() {
        AccessPolicy p = new AccessPolicy();
        p.setRanking("user < admin");
        p.setGlobalRoles("global_admin");
        AccessPolicy.Decision d = p.decide(Fakes.identity("u", "User", "user"),
                Fakes.identity("m", "Multi", "editor,global_admin"), null);
        assertTrue(d.expected);
        assertEquals("global", d.label);
    }

    @Test public void identityWithoutGlobalRoleIsNotGlobal() {
        assertFalse(policy.isGlobal(employeeAcme));
    }

    @Test public void roleOverrideWinsForRanking() {
        employeeAcme2.roleOverride = "admin";
        // replaying e1's data as an overridden admin is a higher role
        AccessPolicy.Decision d = policy.decide(employeeAcme, employeeAcme2, null);
        assertTrue(d.expected);
    }

    // ---- configuration helpers -------------------------------------------------------------------------

    @Test public void rankingParsesLessThanAndCommas() {
        policy.setRanking("Employee < Manager < Admin");
        assertEquals("employee < manager < admin", policy.rankingText());
        policy.setRanking("a, b, c");
        assertEquals(java.util.List.of("a", "b", "c"), policy.ranking());
    }

    @Test public void parseListDropsBlanksAndDuplicates() {
        assertEquals(java.util.List.of("a", "b"), AccessPolicy.parseList(" a ,, B; a\n"));
        assertTrue(AccessPolicy.parseList(null).isEmpty());
    }

    @Test public void assignmentsRoundTripThroughLoad() {
        policy.setGlobal("g9", true);
        AccessPolicy q = new AccessPolicy();
        q.load("employee < admin", "global_admin", "app_metadata.org_id", policy.assignments(), java.util.List.of("table:p"));
        assertEquals("Acme", q.manualOrg(employeeAcme));
        assertTrue(q.isManualGlobal(Fakes.identity("g9", "G", "x")));
        assertTrue(q.isOrgShared("table:p"));
        assertEquals("app_metadata.org_id", q.orgClaimPath());
    }

    @Test public void listenersFireOnChange() {
        int[] n = {0};
        policy.addListener(() -> n[0]++);
        policy.setRanking("a < b");
        policy.markOrgShared("table:x");
        assertEquals(2, n[0]);
    }
}
