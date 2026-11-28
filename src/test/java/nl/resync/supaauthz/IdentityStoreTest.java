package nl.resync.supaauthz;

import org.junit.Test;

import static org.junit.Assert.*;

public class IdentityStoreTest {

    private static final String A = "a.supabase.co";
    private static final String B = "b.supabase.co";
    private static final String HDR = Identity.SRC_HEADER;

    private final IdentityStore store = new IdentityStore();

    private Identity adopt(String token, String host) {
        return store.observeRaw(token, false, HDR, host, true);
    }

    // ---- adoptUserToken=false -------------------------------------------------------

    @Test public void userJwtWithoutAdoptionCreatesNothing() {
        Identity id = store.observeRaw(Fakes.userJwt("u1", 2000000000L), false, HDR, A, false);
        assertNull(id);
        assertTrue(store.all().isEmpty());
    }

    @Test public void userJwtWithoutAdoptionDoesNotBumpVersion() {
        long v = store.version.get();
        store.observeRaw(Fakes.userJwt("u1", 2000000000L), false, HDR, A, false);
        assertEquals(v, store.version.get());
    }

    @Test public void anonJwtWithoutAdoptionStillSetsAnonKey() {
        String k = Fakes.anonJwt();
        assertNull(store.observeRaw(k, true, HDR, A, false));
        assertEquals(k, store.anonKey(A));
        assertTrue(store.anyAnonKey());
    }

    @Test public void anonJwtWithBearerPrefixIsAccepted() {
        String k = Fakes.anonJwt();
        store.observeRaw("Bearer " + k, false, HDR, A, false);
        assertEquals(k, store.anonKey(A));
    }

    @Test public void publishableKeyFromApikeyHeaderSetsAnonKey() {
        store.observeRaw("sb_publishable_abc123", true, HDR, A, false);
        assertEquals("sb_publishable_abc123", store.anonKey(A));
    }

    @Test public void publishableKeyNotFromApikeyHeaderIsIgnored() {
        store.observeRaw("sb_publishable_abc123", false, HDR, A, false);
        assertNull(store.anonKey(A));
        assertFalse(store.anyAnonKey());
    }

    @Test public void publishableKeyIsNotAJwt() {
        store.observeRaw("sb_publishable_abc123", true, HDR, A, false);
        assertFalse(store.anonKeyIsJwt(A));
    }

    @Test public void anonJwtKeyIsAJwt() {
        store.observeRaw(Fakes.anonJwt(), true, HDR, A, false);
        assertTrue(store.anonKeyIsJwt(A));
    }

    @Test public void anonKeyIsJwtFalseForUnknownHost() { assertFalse(store.anonKeyIsJwt("nope.supabase.co")); }

    @Test public void secretKeySetsServiceRoleSeen() {
        assertFalse(store.serviceRoleSeen);
        store.observeRaw("sb_secret_xyz", true, HDR, A, false);
        assertTrue(store.serviceRoleSeen);
        assertNotNull(store.privilegedKeyKind);
        assertTrue(store.privilegedKeyKind.contains("sb_secret_"));
        assertTrue(store.privilegedKeyKind.contains(A));
    }

    @Test public void secretKeyIsNotStoredAsAnonKey() {
        store.observeRaw("sb_secret_xyz", true, HDR, A, false);
        assertNull(store.anonKey(A));
    }

    @Test public void serviceRoleJwtSetsServiceRoleSeen() {
        store.observeRaw(Fakes.serviceRoleJwt(), false, HDR, A, false);
        assertTrue(store.serviceRoleSeen);
        assertTrue(store.privilegedKeyKind.contains("service_role"));
        assertTrue(store.all().isEmpty());
    }

    @Test public void serviceRoleJwtInBearerSetsServiceRoleSeen() {
        store.observeRaw("Bearer " + Fakes.serviceRoleJwt(), false, HDR, A, true);
        assertTrue(store.serviceRoleSeen);
    }

    @Test public void privilegedKindsAccumulate() {
        store.observeRaw("sb_secret_xyz", true, HDR, A, false);
        store.observeRaw(Fakes.serviceRoleJwt(), false, HDR, B, false);
        assertTrue(store.privilegedKeyKind.contains("sb_secret_"));
        assertTrue(store.privilegedKeyKind.contains("service_role"));
    }

    @Test public void nullBlankAndGarbageAreIgnored() {
        assertNull(store.observeRaw(null, true, HDR, A, true));
        assertNull(store.observeRaw("   ", true, HDR, A, true));
        assertNull(store.observeRaw("Bearer ", true, HDR, A, true));
        assertNull(store.observeRaw("not-a-jwt", true, HDR, A, true));
        assertTrue(store.all().isEmpty());
        assertFalse(store.serviceRoleSeen);
    }

    // ---- anon keys per host ------------------------------------------------------------------

    @Test public void anonKeysArePerHost() {
        String ka = Fakes.anonJwt("a");
        String kb = Fakes.anonJwt("b");
        store.observeRaw(ka, true, HDR, A, false);
        store.observeRaw(kb, true, HDR, B, false);
        assertEquals(ka, store.anonKey(A));
        assertEquals(kb, store.anonKey(B));
    }

    @Test public void anonKeyOfHostNotOverwrittenByOtherHost() {
        String ka = Fakes.anonJwt("a");
        store.observeRaw(ka, true, HDR, A, false);
        store.observeRaw(Fakes.anonJwt("b"), true, HDR, B, false);
        assertEquals(ka, store.anonKey(A));
    }

    @Test public void anonKeyHostLookupIsCaseInsensitive() {
        String ka = Fakes.anonJwt("a");
        store.observeRaw(ka, true, HDR, "A.Supabase.CO", false);
        assertEquals(ka, store.anonKey("a.supabase.co"));
        assertEquals(ka, store.anonKey("A.SUPABASE.CO"));
    }

    @Test public void anonKeyOnSameHostIsUpdated() {
        store.observeRaw(Fakes.anonJwt("one"), true, HDR, A, false);
        String second = Fakes.anonJwt("two");
        store.observeRaw(second, true, HDR, A, false);
        assertEquals(second, store.anonKey(A));
    }

    @Test public void anonKeyWithEmptyHostIsNotStored() {
        store.observeRaw(Fakes.anonJwt(), true, HDR, "", false);
        assertFalse(store.anyAnonKey());
    }

    // ---- creating identities --------------------------------------------------------------

    @Test public void userJwtWithAdoptionCreatesIdentityOnHost() {
        Identity id = adopt(Fakes.userJwt("u1", 2000000000L), "A.supabase.co");
        assertNotNull(id);
        assertEquals("u1", id.sub);
        assertEquals("a.supabase.co", id.host);
        assertEquals(2000000000L, id.expEpochSeconds);
        assertEquals(1, id.tokenUpdates);
        assertEquals(HDR, id.tokenSource);
        assertSame(id, store.get("u1"));
    }

    @Test public void identitiesGetSequentialLabels() {
        Identity a = adopt(Fakes.userJwt("u1", 2000000000L), A);
        Identity b = adopt(Fakes.userJwt("u2", 2000000000L), A);
        assertEquals("Identity 1", a.label);
        assertEquals("Identity 2", b.label);
    }

    @Test public void sameTokenTwiceDoesNotCountAsUpdate() {
        String t = Fakes.userJwt("u1", 2000000000L);
        adopt(t, A);
        Identity id = adopt(t, A);
        assertEquals(1, id.tokenUpdates);
    }

    @Test public void claimsAreCopiedFromToken() {
        String t = Fakes.jwt("{\"sub\":\"u1\",\"email\":\"a@example.com\",\"phone\":\"+31\",\"role\":\"authenticated\",\"exp\":2000000000,"
                + "\"app_metadata\":{\"role\":\"admin\"},\"user_metadata\":{\"full_name\":\"Alice\"}}");
        Identity id = adopt(t, A);
        assertEquals("a@example.com", id.email);
        assertEquals("+31", id.phone);
        assertEquals("Alice", id.name);
        assertEquals("authenticated", id.role);
        assertEquals("admin", id.appRole);
        assertEquals("app_metadata", id.appRoleSource);
        assertEquals(t, id.accessToken);
    }

    // ---- newest token by exp -------------------------------------------------------------------

    @Test public void newerExpReplacesToken() {
        adopt(Fakes.userJwt("u1", 1000L), A);
        String newer = Fakes.userJwt("u1", 2000L);
        Identity id = adopt(newer, A);
        assertEquals(newer, id.accessToken);
        assertEquals(2000L, id.expEpochSeconds);
        assertEquals(2, id.tokenUpdates);
    }

    @Test public void olderExpIsIgnored() {
        String current = Fakes.userJwt("u1", 2000L);
        adopt(current, A);
        Identity id = adopt(Fakes.userJwt("u1", 1000L), A);
        assertEquals(current, id.accessToken);
        assertEquals(2000L, id.expEpochSeconds);
        assertEquals(1, id.tokenUpdates);
    }

    @Test public void olderTokenDoesNotOverwriteRole() {
        adopt(Fakes.userJwt("u1", 2000L, "\"app_metadata\":{\"role\":\"admin\"}"), A);
        Identity id = adopt(Fakes.userJwt("u1", 1000L, "\"app_metadata\":{\"role\":\"user\"}"), A);
        assertEquals("admin", id.appRole);
    }

    @Test public void equalExpReplacesToken() {
        adopt(Fakes.userJwt("u1", 2000L, "\"n\":1"), A);
        String other = Fakes.userJwt("u1", 2000L, "\"n\":2");
        Identity id = adopt(other, A);
        assertEquals(other, id.accessToken);
        assertEquals(2, id.tokenUpdates);
    }

    @Test public void newTokenRoleChangeIsPickedUp() {
        adopt(Fakes.userJwt("u1", 1000L, "\"app_metadata\":{\"role\":\"user\"}"), A);
        Identity id = adopt(Fakes.userJwt("u1", 2000L, "\"app_metadata\":{\"role\":\"admin\"}"), A);
        assertEquals("admin", id.appRole);
    }

    @Test public void newTokenWithoutEmailKeepsKnownEmail() {
        adopt(Fakes.userJwt("u1", 1000L, "\"email\":\"a@example.com\""), A);
        Identity id = adopt(Fakes.userJwt("u1", 2000L), A);
        assertEquals("a@example.com", id.email);
    }

    // ---- poisoning regression and recovery ---------------------------------------------------------

    @Test public void forgedTokenWithoutAdoptionChangesNothing() {
        String real = Fakes.userJwt("u1", 2000L, "\"app_metadata\":{\"role\":\"user\"}");
        Identity id = adopt(real, A);
        long version = store.version.get();
        String forged = Fakes.userJwt("u1", 9999999999L, "\"app_metadata\":{\"role\":\"admin\"}");

        Identity result = store.observeRaw(forged, false, HDR, A, false);

        assertNull(result);
        assertEquals(real, id.accessToken);
        assertEquals(2000L, id.expEpochSeconds);
        assertEquals("user", id.appRole);
        assertEquals(1, id.tokenUpdates);
        assertEquals(version, store.version.get());
    }

    @Test public void forgedTokenWithoutAdoptionViaBearerHeaderChangesNothing() {
        String real = Fakes.userJwt("u1", 2000L);
        Identity id = adopt(real, A);
        store.observeRaw("Bearer " + Fakes.userJwt("u1", 9999999999L), false, HDR, A, false);
        assertEquals(real, id.accessToken);
    }

    @Test public void forgedTokenWithoutAdoptionDoesNotCreateAnIdentity() {
        store.observeRaw(Fakes.userJwt("ghost", 9999999999L), false, HDR, A, false);
        assertNull(store.get("ghost"));
    }

    @Test public void rejectedTokenIsReplacedByOlderExpToken() {
        String current = Fakes.userJwt("u1", 2000L);
        Identity id = adopt(current, A);
        store.markAccessTokenRejected(id, current, "JWT expired");
        assertTrue(id.currentTokenRejected());

        String older = Fakes.userJwt("u1", 1000L);
        Identity after = adopt(older, A);

        assertEquals(older, after.accessToken);
        assertEquals(1000L, after.expEpochSeconds);
        assertFalse(after.currentTokenRejected());
    }

    // adopt() stands for "the server accepted or issued this token". A token that was
    // rejected once (clock skew between auth and PostgREST) and is accepted later is fine again.

    @Test public void rejectedTokenAcceptedLaterIsAdoptedAgainAndNoLongerRejected() {
        String skewed = Fakes.userJwt("u1", 2000L);
        Identity id = adopt(skewed, A);
        store.markAccessTokenRejected(id, skewed, "PGRST303");
        String other = Fakes.userJwt("u1", 1000L);
        adopt(other, A);

        Identity again = adopt(skewed, A);

        assertEquals(skewed, again.accessToken);
        assertFalse(again.currentTokenRejected());
        assertNull(again.rejectedAccessToken);
    }

    @Test public void currentRejectedTokenAcceptedAgainClearsTheRejection() {
        String skewed = Fakes.userJwt("u1", 2000L);
        Identity id = adopt(skewed, A);
        store.markAccessTokenRejected(id, skewed, "PGRST303");
        assertTrue(id.currentTokenRejected());

        Identity again = adopt(skewed, A);

        assertEquals(1, again.tokenUpdates);
        assertFalse(again.currentTokenRejected());
    }

    @Test public void rejectionIsNotClearedByAnUnverifiedHeader() {
        String bad = Fakes.userJwt("u1", 2000L);
        Identity id = adopt(bad, A);
        store.markAccessTokenRejected(id, bad, "JWT expired");
        store.observeRaw("Bearer " + bad, false, HDR, A, false);
        assertTrue(id.currentTokenRejected());
    }

    // ---- an identity never moves to another project -------------------------------------------

    @Test public void sameSubOnAnotherProjectIsIgnored() {
        String prod = Fakes.userJwt("u1", 2000L);
        Identity id = adopt(prod, A);
        String staging = Fakes.userJwt("u1", 9000L);

        assertNull(store.observeRaw(staging, false, HDR, "b.supabase.co", true));

        assertEquals(A, id.host);
        assertEquals(prod, id.accessToken);
        assertTrue(store.active("b.supabase.co").isEmpty());
    }

    @Test public void sessionOfAnotherProjectDoesNotReplaceTheRefreshToken() {
        String prod = Fakes.userJwt("u1", 2000L);
        store.observeSession(prod, "PROD_RT", Identity.SRC_AUTH, A);
        Identity id = store.get("u1");

        store.observeSession(Fakes.userJwt("u1", 9000L), "STAGING_RT", Identity.SRC_AUTH, "b.supabase.co");

        assertEquals(A, id.host);
        assertEquals("PROD_RT", id.refreshToken);
        assertEquals(prod, id.accessToken);
    }

    @Test public void userTokenWithoutAProjectIsNotKept() {
        assertNull(store.observeRaw(Fakes.userJwt("u7", 2000L), false, HDR, "", true));
        assertNull(store.get("u7"));
    }

    @Test public void markRejectedIgnoredWhenTokenIsNotCurrent() {
        String current = Fakes.userJwt("u1", 2000L);
        Identity id = adopt(current, A);
        store.markAccessTokenRejected(id, Fakes.userJwt("u1", 1L), "x");
        assertFalse(id.currentTokenRejected());
        assertNull(id.rejectedAccessToken);
    }

    @Test public void unrejectedCurrentTokenStillIgnoresOlderOne() {
        String current = Fakes.userJwt("u1", 2000L);
        adopt(current, A);
        Identity id = adopt(Fakes.userJwt("u1", 1000L), A);
        assertEquals(current, id.accessToken);
    }

    // ---- observeSession ----------------------------------------------------------------------------------

    @Test public void sessionStoresRefreshTokenWhenAccessTokenAdopted() {
        String t = Fakes.userJwt("u1", 2000L);
        Identity id = store.observeSession(t, "refresh-1", Identity.SRC_AUTH, A);
        assertEquals("refresh-1", id.refreshToken);
        assertEquals(Identity.SRC_AUTH, id.refreshTokenSource);
        assertTrue(id.canRefresh());
    }

    @Test public void sessionStoresRefreshTokenWhenAccessTokenIsTheOneHeld() {
        String t = Fakes.userJwt("u1", 2000L);
        adopt(t, A);
        Identity id = store.observeSession(t, "refresh-1", Identity.SRC_AUTH, A);
        assertEquals("refresh-1", id.refreshToken);
    }

    @Test public void sessionDoesNotStoreRefreshTokenOfOlderAccessToken() {
        adopt(Fakes.userJwt("u1", 2000L), A);
        Identity id = store.observeSession(Fakes.userJwt("u1", 1000L), "old-refresh", Identity.SRC_AUTH, A);
        assertNull(id.refreshToken);
    }

    @Test public void sessionOlderPairDoesNotOverwriteNewerRefreshToken() {
        store.observeSession(Fakes.userJwt("u1", 2000L), "new-refresh", Identity.SRC_AUTH, A);
        Identity id = store.observeSession(Fakes.userJwt("u1", 1000L), "old-refresh", Identity.SRC_AUTH, A);
        assertEquals("new-refresh", id.refreshToken);
    }

    @Test public void sessionNewerPairReplacesRefreshToken() {
        store.observeSession(Fakes.userJwt("u1", 1000L), "r1", Identity.SRC_AUTH, A);
        Identity id = store.observeSession(Fakes.userJwt("u1", 2000L), "r2", Identity.SRC_AUTH, A);
        assertEquals("r2", id.refreshToken);
    }

    @Test public void sessionWithBlankRefreshTokenKeepsExisting() {
        String t = Fakes.userJwt("u1", 2000L);
        store.observeSession(t, "r1", Identity.SRC_AUTH, A);
        Identity id = store.observeSession(t, "  ", Identity.SRC_AUTH, A);
        assertEquals("r1", id.refreshToken);
    }

    @Test public void sessionWithNullRefreshTokenStillAdoptsAccessToken() {
        Identity id = store.observeSession(Fakes.userJwt("u1", 2000L), null, Identity.SRC_AUTH, A);
        assertNotNull(id);
        assertNull(id.refreshToken);
    }

    @Test public void sessionWithAnonKeyReturnsNull() {
        assertNull(store.observeSession(Fakes.anonJwt(), "r", Identity.SRC_AUTH, A));
    }

    @Test public void sessionNewRefreshTokenClearsRefreshProblem() {
        String t = Fakes.userJwt("u1", 2000L);
        Identity id = store.observeSession(t, "r1", Identity.SRC_AUTH, A);
        store.markRefreshDead(id, "r1", "used");
        assertFalse(id.canRefresh());
        store.observeSession(Fakes.userJwt("u1", 3000L), "r2", Identity.SRC_AUTH, A);
        assertNull(id.refreshProblem);
        assertTrue(id.canRefresh());
    }

    @Test public void markRefreshDeadIgnoredForNewerRefreshToken() {
        Identity id = store.observeSession(Fakes.userJwt("u1", 2000L), "r2", Identity.SRC_AUTH, A);
        store.markRefreshDead(id, "r1", "used");
        assertNull(id.refreshProblem);
    }

    @Test public void findByRefreshToken() {
        Identity id = store.observeSession(Fakes.userJwt("u1", 2000L), "r1", Identity.SRC_AUTH, A);
        assertSame(id, store.findByRefreshToken("r1"));
        assertNull(store.findByRefreshToken("other"));
        assertNull(store.findByRefreshToken(null));
    }

    // ---- lookup by host ------------------------------------------------------------------------------------------

    @Test public void matchByAuthorizationOwnHost() {
        String t = Fakes.userJwt("u1", 2000L);
        Identity id = adopt(t, A);
        assertSame(id, store.matchByAuthorization("Bearer " + t, A));
    }

    @Test public void matchByAuthorizationOwnHostCaseInsensitive() {
        String t = Fakes.userJwt("u1", 2000L);
        Identity id = adopt(t, A);
        assertSame(id, store.matchByAuthorization("Bearer " + t, "A.SUPABASE.CO"));
    }

    @Test public void matchByAuthorizationOtherHostIsNull() {
        String t = Fakes.userJwt("u1", 2000L);
        adopt(t, A);
        assertNull(store.matchByAuthorization("Bearer " + t, B));
    }

    @Test public void matchByAuthorizationMatchesRefreshedTokenBySub() {
        Identity id = adopt(Fakes.userJwt("u1", 2000L), A);
        assertSame(id, store.matchByAuthorization("Bearer " + Fakes.userJwt("u1", 1L), A));
    }

    @Test public void matchByAuthorizationUnknownSubIsNull() {
        adopt(Fakes.userJwt("u1", 2000L), A);
        assertNull(store.matchByAuthorization("Bearer " + Fakes.userJwt("u2", 2000L), A));
    }

    @Test public void matchByAuthorizationAnonKeyAndGarbageAreNull() {
        adopt(Fakes.userJwt("u1", 2000L), A);
        assertNull(store.matchByAuthorization("Bearer " + Fakes.anonJwt(), A));
        assertNull(store.matchByAuthorization("garbage", A));
        assertNull(store.matchByAuthorization(null, A));
    }

    @Test public void activeForHostOnlyReturnsThatHostsIdentities() {
        Identity ia = adopt(Fakes.userJwt("u1", 2000L), A);
        Identity ib = adopt(Fakes.userJwt("u2", 2000L), B);
        assertEquals(java.util.List.of(ia), store.active(A));
        assertEquals(java.util.List.of(ib), store.active(B));
        assertEquals(2, store.active().size());
    }

    @Test public void activeForHostSkipsInactiveIdentities() {
        Identity ia = adopt(Fakes.userJwt("u1", 2000L), A);
        ia.active = false;
        assertTrue(store.active(A).isEmpty());
        assertTrue(store.active().isEmpty());
    }

    @Test public void activeForUnknownHostIsEmpty() {
        adopt(Fakes.userJwt("u1", 2000L), A);
        assertTrue(store.active("nope.supabase.co").isEmpty());
    }

    @Test public void activeForHostIsCaseInsensitive() {
        adopt(Fakes.userJwt("u1", 2000L), A);
        assertEquals(1, store.active("A.Supabase.Co").size());
    }

    @Test public void removeForgetsIdentity() {
        adopt(Fakes.userJwt("u1", 2000L), A);
        long v = store.version.get();
        store.remove("u1");
        assertNull(store.get("u1"));
        assertTrue(store.all().isEmpty());
        assertTrue(store.version.get() > v);
    }

    @Test public void removeUnknownOrNullIsHarmless() {
        long v = store.version.get();
        store.remove("nope");
        store.remove(null);
        assertEquals(v, store.version.get());
    }

    @Test public void removedIdentityComesBackWhenSeenAgain() {
        adopt(Fakes.userJwt("u1", 2000L), A);
        store.remove("u1");
        assertNotNull(adopt(Fakes.userJwt("u1", 2000L), A));
        assertNotNull(store.get("u1"));
    }

    @Test public void activeWithUnusableTokenFindsExpiredAndRejected() {
        Identity expired = adopt(Fakes.userJwt("old", 1L), A);
        String t = Fakes.userJwt("rej", 4000000000L);
        Identity rejected = adopt(t, A);
        store.markAccessTokenRejected(rejected, t, "JWT expired");
        adopt(Fakes.userJwt("fine", 4000000000L), A);
        java.util.List<Identity> bad = store.activeWithUnusableToken(0);
        assertEquals(2, bad.size());
        assertTrue(bad.contains(expired));
        assertTrue(bad.contains(rejected));
    }

    // ---- is_anonymous ------------------------------------------------------------------------------------------------

    @Test public void isAnonymousClaimMarksAnonymousUser() {
        Identity id = adopt(Fakes.userJwt("u1", 2000L, "\"is_anonymous\":true"), A);
        assertTrue(id.anonymousUser);
    }

    @Test public void isAnonymousFalseClaimIsNotAnonymousUser() {
        Identity id = adopt(Fakes.userJwt("u1", 2000L, "\"is_anonymous\":false"), A);
        assertFalse(id.anonymousUser);
    }

    @Test public void anonymousUserContactSaysAnonymousSignIn() {
        Identity id = adopt(Fakes.userJwt("u1", 2000L, "\"is_anonymous\":true"), A);
        assertEquals("anonymous sign-in", id.contact());
    }

    @Test public void anonymousUserWithEmailShowsEmail() {
        Identity id = adopt(Fakes.userJwt("u1", 2000L, "\"is_anonymous\":true,\"email\":\"a@example.com\""), A);
        assertEquals("a@example.com", id.contact());
    }

    @Test public void anonymousUserWithNameShowsName() {
        Identity id = adopt(Fakes.userJwt("u1", 2000L, "\"is_anonymous\":true,\"user_metadata\":{\"name\":\"Bob\"}"), A);
        assertEquals("Bob", id.contact());
    }

    @Test public void anonymousUserWithPhoneShowsPhone() {
        Identity id = adopt(Fakes.userJwt("u1", 2000L, "\"is_anonymous\":true,\"phone\":\"+316\""), A);
        assertEquals("+316", id.contact());
    }

    @Test public void regularUserWithoutContactShowsShortSub() {
        Identity id = adopt(Fakes.userJwt("0123456789abcdef", 2000L), A);
        assertTrue(id.contact(), id.contact().startsWith("sub 01234567"));
    }

    @Test public void anonymousUserStillGetsAnIdentity() {
        // is_anonymous users have a sub and role authenticated: real user rows
        assertNotNull(adopt(Fakes.userJwt("u1", 2000L, "\"is_anonymous\":true"), A));
    }
}
