package nl.resync.supaauthz;

import org.junit.Test;

import static org.junit.Assert.*;

public class JwtTest {

    private static Jwt parse(String payload) { return Jwt.parse(Fakes.jwt(payload)); }

    // ---- parsing basics ---------------------------------------------------------------------------------

    @Test public void parsesUserSession() {
        Jwt j = parse("{\"sub\":\"u1\",\"email\":\"a@example.com\",\"phone\":\"+31\",\"role\":\"authenticated\",\"exp\":1700000000}");
        assertNotNull(j);
        assertEquals("u1", j.sub);
        assertEquals("a@example.com", j.email);
        assertEquals("+31", j.phone);
        assertEquals("authenticated", j.role);
        assertEquals(1700000000L, j.expEpochSeconds);
        assertTrue(j.isUserSession());
    }

    @Test public void bearerPrefixIsStripped() {
        assertNotNull(Jwt.parse("Bearer " + Fakes.userJwt("u1", 1L)));
        assertNotNull(Jwt.parse("bearer " + Fakes.userJwt("u1", 1L)));
    }

    @Test public void surroundingWhitespaceIsTrimmed() {
        assertNotNull(Jwt.parse("  " + Fakes.userJwt("u1", 1L) + " \n"));
    }

    @Test public void nonJwtStringsAreNull() {
        assertNull(Jwt.parse(null));
        assertNull(Jwt.parse(""));
        assertNull(Jwt.parse("not-a-jwt"));
        assertNull(Jwt.parse("sb_publishable_abc"));
        assertNull(Jwt.parse("sb_secret_abc"));
        assertNull(Jwt.parse("Bearer "));
        assertNull(Jwt.parse("a.b"));            // payload not base64 json
        assertNull(Jwt.parse("..."));
    }

    @Test public void payloadThatIsNotJsonIsNull() {
        assertNull(Jwt.parse(Fakes.b64("{}") + "." + Fakes.b64("hello") + ".sig"));
    }

    @Test public void payloadWithNeitherSubNorRoleIsNull() {
        assertNull(parse("{\"iss\":\"x\",\"exp\":1}"));
    }

    @Test public void invalidBase64PayloadIsNull() {
        assertNull(Jwt.parse("aaa.!!!!.sig"));
    }

    @Test public void tokenWithTwoPartsIsAccepted() {
        assertNotNull(Jwt.parse(Fakes.b64("{}") + "." + Fakes.b64("{\"sub\":\"u\"}")));
    }

    @Test public void expMissingIsZero() { assertEquals(0L, parse("{\"sub\":\"u\"}").expEpochSeconds); }

    @Test public void expAsFloatIsTruncated() { assertEquals(1700000000L, parse("{\"sub\":\"u\",\"exp\":1700000000.9}").expEpochSeconds); }

    @Test public void expGarbageIsZero() { assertEquals(0L, parse("{\"sub\":\"u\",\"exp\":\"soon\"}").expEpochSeconds); }

    // ---- role / isUserSession -----------------------------------------------------------------------------------

    @Test public void topLevelRoleIsNotConfusedWithAppMetadataRole() {
        Jwt j = parse("{\"app_metadata\":{\"role\":\"admin\"},\"sub\":\"u\",\"role\":\"authenticated\"}");
        assertEquals("authenticated", j.role);
        assertEquals("admin", j.appRole);
    }

    @Test public void topLevelRoleIsNotConfusedWithUserMetadataRole() {
        Jwt j = parse("{\"user_metadata\":{\"role\":\"admin\"},\"sub\":\"u\",\"role\":\"authenticated\"}");
        assertEquals("authenticated", j.role);
    }

    @Test public void anonKeyIsNotAUserSession() {
        Jwt j = parse("{\"role\":\"anon\",\"exp\":1}");
        assertNotNull(j);
        assertNull(j.sub);
        assertFalse(j.isUserSession());
    }

    @Test public void serviceRoleKeyIsNotAUserSession() {
        assertFalse(parse("{\"role\":\"service_role\"}").isUserSession());
    }

    @Test public void subWithServiceRoleIsNotAUserSession() {
        assertFalse(parse("{\"sub\":\"u\",\"role\":\"service_role\"}").isUserSession());
    }

    @Test public void subWithAnonRoleIsNotAUserSession() {
        assertFalse(parse("{\"sub\":\"u\",\"role\":\"anon\"}").isUserSession());
    }

    @Test public void subWithoutRoleIsAUserSession() {
        assertTrue(parse("{\"sub\":\"u\"}").isUserSession());
    }

    // ---- appRole order ---------------------------------------------------------------------------------------------

    @Test public void appRoleFromAppMetadataRole() {
        Jwt j = parse("{\"sub\":\"u\",\"app_metadata\":{\"role\":\"admin\"}}");
        assertEquals("admin", j.appRole);
        assertEquals("app_metadata", j.appRoleSource);
    }

    @Test public void appRoleFromAppMetadataRolesArray() {
        Jwt j = parse("{\"sub\":\"u\",\"app_metadata\":{\"roles\":[\"admin\",\"editor\"]}}");
        assertEquals("admin,editor", j.appRole);
        assertEquals("app_metadata", j.appRoleSource);
    }

    @Test public void appMetadataRoleBeatsRolesArray() {
        Jwt j = parse("{\"sub\":\"u\",\"app_metadata\":{\"roles\":[\"x\"],\"role\":\"admin\"}}");
        assertEquals("admin", j.appRole);
    }

    @Test public void appRoleFromUserRoleClaim() {
        Jwt j = parse("{\"sub\":\"u\",\"user_role\":\"manager\"}");
        assertEquals("manager", j.appRole);
        assertEquals("user_role claim", j.appRoleSource);
    }

    @Test public void appRoleFromUserMetadata() {
        Jwt j = parse("{\"sub\":\"u\",\"user_metadata\":{\"role\":\"admin\"}}");
        assertEquals("admin", j.appRole);
        assertEquals("user_metadata", j.appRoleSource);
    }

    @Test public void appMetadataBeatsUserRoleClaim() {
        Jwt j = parse("{\"sub\":\"u\",\"user_role\":\"manager\",\"app_metadata\":{\"role\":\"admin\"}}");
        assertEquals("admin", j.appRole);
        assertEquals("app_metadata", j.appRoleSource);
    }

    @Test public void userRoleClaimBeatsUserMetadata() {
        Jwt j = parse("{\"sub\":\"u\",\"user_metadata\":{\"role\":\"admin\"},\"user_role\":\"manager\"}");
        assertEquals("manager", j.appRole);
        assertEquals("user_role claim", j.appRoleSource);
    }

    @Test public void userMetadataIsLastResortEvenWhenListedFirst() {
        Jwt j = parse("{\"user_metadata\":{\"role\":\"admin\"},\"sub\":\"u\",\"app_metadata\":{\"roles\":[\"viewer\"]}}");
        assertEquals("viewer", j.appRole);
        assertEquals("app_metadata", j.appRoleSource);
    }

    @Test public void blankAppMetadataRoleFallsThrough() {
        Jwt j = parse("{\"sub\":\"u\",\"app_metadata\":{\"role\":\" \"},\"user_role\":\"manager\"}");
        assertEquals("manager", j.appRole);
    }

    @Test public void emptyRolesArrayFallsThrough() {
        Jwt j = parse("{\"sub\":\"u\",\"app_metadata\":{\"roles\":[]},\"user_metadata\":{\"role\":\"member\"}}");
        assertEquals("member", j.appRole);
        assertEquals("user_metadata", j.appRoleSource);
    }

    @Test public void noAppRoleIsNull() {
        Jwt j = parse("{\"sub\":\"u\",\"role\":\"authenticated\"}");
        assertNull(j.appRole);
        assertNull(j.appRoleSource);
    }

    @Test public void appMetadataProviderIsNotARole() {
        Jwt j = parse("{\"sub\":\"u\",\"app_metadata\":{\"provider\":\"email\"}}");
        assertNull(j.appRole);
    }

    // ---- other claims ------------------------------------------------------------------------------------------------

    @Test public void nameFromUserMetadataFullName() {
        assertEquals("Alice A", parse("{\"sub\":\"u\",\"user_metadata\":{\"full_name\":\"Alice A\",\"name\":\"x\"}}").name);
    }

    @Test public void nameFallsBackThroughKeys() {
        assertEquals("n", parse("{\"sub\":\"u\",\"user_metadata\":{\"name\":\"n\"}}").name);
        assertEquals("d", parse("{\"sub\":\"u\",\"user_metadata\":{\"display_name\":\"d\"}}").name);
        assertEquals("un", parse("{\"sub\":\"u\",\"user_metadata\":{\"username\":\"un\"}}").name);
    }

    @Test public void emailFallsBackToUserMetadata() {
        assertEquals("m@example.com", parse("{\"sub\":\"u\",\"user_metadata\":{\"email\":\"m@example.com\"}}").email);
    }

    @Test public void topLevelEmailBeatsUserMetadataEmail() {
        assertEquals("t@example.com", parse("{\"sub\":\"u\",\"email\":\"t@example.com\",\"user_metadata\":{\"email\":\"m@example.com\"}}").email);
    }

    @Test public void blankEmailIsNull() { assertNull(parse("{\"sub\":\"u\",\"email\":\"\"}").email); }

    @Test public void isAnonymousClaimTrue() { assertTrue(parse("{\"sub\":\"u\",\"is_anonymous\":true}").anonymousUser); }
    @Test public void isAnonymousClaimFalse() { assertFalse(parse("{\"sub\":\"u\",\"is_anonymous\":false}").anonymousUser); }
    @Test public void isAnonymousClaimMissing() { assertFalse(parse("{\"sub\":\"u\"}").anonymousUser); }
    @Test public void isAnonymousNestedDoesNotCount() {
        assertFalse(parse("{\"sub\":\"u\",\"user_metadata\":{\"is_anonymous\":true}}").anonymousUser);
    }

    @Test public void payloadIsKeptForClaimLookups() {
        Jwt j = parse("{\"sub\":\"u\",\"app_metadata\":{\"org_id\":\"o1\"}}");
        assertEquals("o1", MiniJson.pathText(j.payload, "app_metadata.org_id"));
    }

    @Test public void expiredHelpers() {
        assertTrue(parse("{\"sub\":\"u\",\"exp\":1}").isExpired());
        assertFalse(parse("{\"sub\":\"u\",\"exp\":4000000000}").isExpired());
        assertFalse(parse("{\"sub\":\"u\"}").isExpired());
        assertEquals("EXPIRED", parse("{\"sub\":\"u\",\"exp\":1}").expiryDescription());
        assertEquals("?", parse("{\"sub\":\"u\"}").expiryDescription());
    }
}
