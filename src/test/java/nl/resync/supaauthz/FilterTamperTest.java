package nl.resync.supaauthz;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.Test;

public class FilterTamperTest {

    private static final String T = "/rest/v1/invoices";

    private static List<String> l(String... s) {
        return Arrays.asList(s);
    }

    // ---- isTableRead ----

    @Test
    public void aGetOnOneTableSegmentIsATableRead() {
        assertTrue(FilterTamper.isTableRead("GET", T));
        assertTrue(FilterTamper.isTableRead("get", T + "?select=id"));
        assertTrue(FilterTamper.isTableRead("Get", T + "?"));
    }

    @Test
    public void otherMethodsAreNotTableReads() {
        assertFalse(FilterTamper.isTableRead("POST", T));
        assertFalse(FilterTamper.isTableRead("PATCH", T));
        assertFalse(FilterTamper.isTableRead("DELETE", T));
        assertFalse(FilterTamper.isTableRead("HEAD", T));
    }

    @Test
    public void onlyExactlyOneNonEmptySegmentCounts() {
        assertFalse(FilterTamper.isTableRead("GET", "/rest/v1/"));
        assertFalse(FilterTamper.isTableRead("GET", "/rest/v1"));
        assertFalse(FilterTamper.isTableRead("GET", "/rest/v1/?select=id"));
        assertFalse(FilterTamper.isTableRead("GET", "/rest/v1/a/b"));
        assertFalse(FilterTamper.isTableRead("GET", "/rest/v1/rpc"));
        assertFalse(FilterTamper.isTableRead("GET", "/rest/v1/rpc/x"));
        assertTrue(FilterTamper.isTableRead("GET", "/rest/v1/rpcs"));
    }

    @Test
    public void otherApisAreNotTableReads() {
        assertFalse(FilterTamper.isTableRead("GET", "/storage/v1/object/x"));
        assertFalse(FilterTamper.isTableRead("GET", "/auth/v1/user"));
        assertFalse(FilterTamper.isTableRead("GET", "/foo/rest/v1/invoices"));
    }

    @Test
    public void theQueryDoesNotInfluenceTableRead() {
        assertFalse(FilterTamper.isTableRead("GET", "/rest/v1/?x=/rest/v1/a"));
        assertTrue(FilterTamper.isTableRead("GET", T + "?a=/b/c"));
    }

    // ---- filters ----

    @Test
    public void noQueryMeansNoFilters() {
        assertEquals(Collections.emptyList(), FilterTamper.filters(T));
        assertEquals(Collections.emptyList(), FilterTamper.filters(T + "?"));
    }

    @Test
    public void filtersKeepOriginalOrderAndSkipModifiers() {
        assertEquals(l("user_id=eq.4f1c", "status=neq.x"),
                FilterTamper.filters(T + "?select=id,total&user_id=eq.4f1c&order=created_at.desc&limit=20&status=neq.x&offset=5"));
    }

    @Test
    public void everyListedModifierIsNotAFilter() {
        assertEquals(Collections.emptyList(),
                FilterTamper.filters(T + "?select=*&order=a&limit=1&offset=2&columns=a,b&on_conflict=id"));
    }

    @Test
    public void anEmbeddedLimitIsNotAFilter() {
        assertEquals(Collections.emptyList(),
                FilterTamper.filters(T + "?select=*,comments(*)&comments.limit=5&comments.offset=1&comments.order=id"));
    }

    @Test
    public void embeddedFiltersAreFilters() {
        assertEquals(l("comments.status=eq.open", "comments.or=(a.eq.1,b.eq.2)"),
                FilterTamper.filters(T + "?comments.status=eq.open&comments.or=(a.eq.1,b.eq.2)"));
    }

    @Test
    public void andOrAndNotAndGroupsAreFilters() {
        assertEquals(l("and=(a.eq.1,b.eq.2)", "or=(a.eq.1,b.eq.2)", "not.and=(a.eq.1,b.eq.2)"),
                FilterTamper.filters(T + "?and=(a.eq.1,b.eq.2)&or=(a.eq.1,b.eq.2)&not.and=(a.eq.1,b.eq.2)"));
    }

    @Test
    public void emptyPartsAreIgnored() {
        assertEquals(l("a=eq.1", "b=eq.2"), FilterTamper.filters(T + "?&&a=eq.1&&b=eq.2&"));
    }

    @Test
    public void aParameterWithoutEqualsIsAFilterWithEmptyValue() {
        assertEquals(l("flag="), FilterTamper.filters(T + "?flag"));
        assertEquals(Collections.emptyList(), FilterTamper.filters(T + "?select"));
    }

    @Test
    public void encodedKeysAndValuesAreDecodedInFilters() {
        assertEquals(l("user_id=eq.1", "name=eq.a b", "q=eq.é"),
                FilterTamper.filters(T + "?user%5Fid=eq.1&name=eq.a%20b&q=eq.%C3%A9"));
        assertEquals(l("name=eq.a b"), FilterTamper.filters(T + "?name=eq.a+b"));
    }

    @Test
    public void anEncodedModifierKeyIsStillAModifier() {
        assertEquals(Collections.emptyList(), FilterTamper.filters(T + "?sel%65ct=id&lim%69t=3"));
    }

    @Test
    public void onlyTheFirstEqualsSplitsKeyFromValue() {
        assertEquals(l("a=eq.b=c"), FilterTamper.filters(T + "?a=eq.b=c"));
    }

    @Test
    public void malformedPercentEscapesDoNotThrow() {
        assertEquals(l("a=eq.%zz", "b=eq.%4"), FilterTamper.filters(T + "?a=eq.%zz&b=eq.%4"));
    }

    // ---- withoutFilters ----

    @Test
    public void withoutFiltersMatchesTheSpecExample() {
        assertEquals("/rest/v1/invoices?select=id,total&order=created_at.desc&limit=100",
                FilterTamper.withoutFilters("/rest/v1/invoices?select=id,total&user_id=eq.abc&order=created_at.desc"));
    }

    @Test
    public void withoutFiltersIsNullWhenThereIsNothingToRemove() {
        assertNull(FilterTamper.withoutFilters(T));
        assertNull(FilterTamper.withoutFilters(T + "?"));
        assertNull(FilterTamper.withoutFilters(T + "?select=id&order=a&limit=5&offset=2"));
        assertNull(FilterTamper.withoutFilters(T + "?&&"));
        assertNull(FilterTamper.withoutFilters(null));
    }

    @Test
    public void limitVariants() {
        assertEquals(T + "?limit=100", FilterTamper.withoutFilters(T + "?a=eq.1"));
        assertEquals(T + "?limit=5", FilterTamper.withoutFilters(T + "?a=eq.1&limit=5"));
        assertEquals(T + "?limit=100", FilterTamper.withoutFilters(T + "?a=eq.1&limit=100"));
        assertEquals(T + "?limit=1", FilterTamper.withoutFilters(T + "?a=eq.1&limit=1"));
        assertEquals(T + "?limit=100", FilterTamper.withoutFilters(T + "?a=eq.1&limit=101"));
        assertEquals(T + "?limit=100", FilterTamper.withoutFilters(T + "?a=eq.1&limit=0"));
        assertEquals(T + "?limit=100", FilterTamper.withoutFilters(T + "?a=eq.1&limit=abc"));
        assertEquals(T + "?limit=100", FilterTamper.withoutFilters(T + "?a=eq.1&limit=-5"));
        assertEquals(T + "?limit=100", FilterTamper.withoutFilters(T + "?a=eq.1&limit="));
        assertEquals(T + "?limit=100", FilterTamper.withoutFilters(T + "?a=eq.1&limit"));
        assertEquals(T + "?limit=100", FilterTamper.withoutFilters(T + "?a=eq.1&limit=99999999999999"));
    }

    @Test
    public void aValidLimitKeepsItsPosition() {
        assertEquals(T + "?select=id&limit=20&order=a",
                FilterTamper.withoutFilters(T + "?select=id&x=eq.1&limit=20&order=a"));
        assertEquals(T + "?limit=100&order=a",
                FilterTamper.withoutFilters(T + "?limit=500&x=eq.1&order=a"));
    }

    @Test
    public void offsetIsRemoved() {
        assertEquals(T + "?select=id&limit=100", FilterTamper.withoutFilters(T + "?select=id&offset=40&a=eq.1"));
    }

    @Test
    public void embeddedModifiersAreKept() {
        assertEquals(T + "?select=*,comments(*)&comments.limit=5&comments.order=id&comments.offset=2&limit=100",
                FilterTamper.withoutFilters(T + "?select=*,comments(*)&comments.status=eq.open&comments.limit=5&comments.order=id&comments.offset=2"));
    }

    @Test
    public void keptParametersAreNotReEncoded() {
        assertEquals(T + "?select=id,na%20me+x&order=a%2Cb.desc&columns=a%2Cb&limit=100",
                FilterTamper.withoutFilters(T + "?select=id,na%20me+x&a=eq.1&order=a%2Cb.desc&columns=a%2Cb"));
    }

    @Test
    public void groupsAndEmbeddedFiltersAreRemoved() {
        assertEquals(T + "?select=id&limit=100",
                FilterTamper.withoutFilters(T + "?select=id&or=(a.eq.1,b.eq.2)&and=(c.eq.1)&not.and=(d.eq.1)&c.x=eq.1&c.or=(a.eq.1)"));
    }

    @Test
    public void encodedFilterKeysAreRemoved() {
        assertEquals(T + "?limit=100", FilterTamper.withoutFilters(T + "?user%5Fid=eq.1"));
    }

    @Test
    public void emptyPartsAreDroppedFromTheRewrite() {
        assertEquals(T + "?select=id&limit=100", FilterTamper.withoutFilters(T + "?&select=id&&a=eq.1&"));
    }

    @Test
    public void aFilterWithoutEqualsIsRemoved() {
        assertEquals(T + "?limit=100", FilterTamper.withoutFilters(T + "?flag"));
    }

    // ---- withSelectAll ----

    @Test
    public void withSelectAllIsNullWithoutAUsableSelect() {
        assertNull(FilterTamper.withSelectAll(T));
        assertNull(FilterTamper.withSelectAll(T + "?"));
        assertNull(FilterTamper.withSelectAll(T + "?a=eq.1"));
        assertNull(FilterTamper.withSelectAll(T + "?select="));
        assertNull(FilterTamper.withSelectAll(T + "?select"));
        assertNull(FilterTamper.withSelectAll(T + "?select=,"));
        assertNull(FilterTamper.withSelectAll(null));
    }

    @Test
    public void withSelectAllIsNullWhenStarIsAlreadyThere() {
        assertNull(FilterTamper.withSelectAll(T + "?select=*"));
        assertNull(FilterTamper.withSelectAll(T + "?select=id,*"));
        assertNull(FilterTamper.withSelectAll(T + "?select=*,author:profiles(name)"));
        assertNull(FilterTamper.withSelectAll(T + "?select=%2A"));
    }

    @Test
    public void aStarInsideAnEmbedDoesNotCountAsTopLevelStar() {
        assertEquals(T + "?select=*,author:profiles(*)", FilterTamper.withSelectAll(T + "?select=id,author:profiles(*)"));
    }

    @Test
    public void plainColumnsBecomeStar() {
        assertEquals(T + "?select=*&user_id=eq.1", FilterTamper.withSelectAll(T + "?select=id,total&user_id=eq.1"));
    }

    @Test
    public void embedsAreKeptInOrder() {
        assertEquals(T + "?select=*,author:profiles(name)",
                FilterTamper.withSelectAll(T + "?select=id,title,author:profiles(name)"));
        assertEquals(T + "?select=*,a(x),b(y)",
                FilterTamper.withSelectAll(T + "?select=a(x),id,b(y)"));
    }

    @Test
    public void innerSpreadAndCountEmbedsAreKept() {
        assertEquals(T + "?select=*,author:profiles!inner(name),...profiles(name),comments(count)",
                FilterTamper.withSelectAll(T + "?select=id,author:profiles!inner(name),...profiles(name),comments(count)"));
    }

    @Test
    public void nestedEmbedsWithCommasStayWhole() {
        assertEquals(T + "?select=*,a(b,c(d,e),f),g(h)",
                FilterTamper.withSelectAll(T + "?select=x,a(b,c(d,e),f),y,g(h)"));
    }

    @Test
    public void encodedSelectIsDecodedAndReEncoded() {
        assertEquals(T + "?select=*,author:profiles(name)",
                FilterTamper.withSelectAll(T + "?select=id%2Ctitle%2Cauthor%3Aprofiles%28name%29"));
    }

    @Test
    public void plusInSelectIsASpace() {
        assertEquals(T + "?select=*,x(a%20b)", FilterTamper.withSelectAll(T + "?select=id,x(a+b)"));
        assertEquals(T + "?select=*,x(a%20b)", FilterTamper.withSelectAll(T + "?select=id,+x(a+b)"));
    }

    @Test
    public void quotedCommasDoNotSplitAndQuotedStarIsNotStar() {
        assertEquals(T + "?select=*,e(f)", FilterTamper.withSelectAll(T + "?select=%22a,b%22,c,e(f)"));
        assertEquals(T + "?select=*", FilterTamper.withSelectAll(T + "?select=%22*%22"));
    }

    @Test
    public void quotedParenthesesDoNotConfuseNesting() {
        assertEquals(T + "?select=*,e(%22a)%22,b)", FilterTamper.withSelectAll(T + "?select=x,e(%22a)%22,b),y"));
    }

    @Test
    public void unsafeCharactersInEmbedsAreEncodedAsUtf8() {
        assertEquals(T + "?select=*,e(%22a%20b%22,%C3%A9)",
                FilterTamper.withSelectAll(T + "?select=id,e(%22a%20b%22,%C3%A9)"));
    }

    @Test
    public void otherParametersKeepPositionAndBytes() {
        assertEquals("/rest/v1/t?a=eq.1&select=*&order=x%2Cy&&limit=5&b=in.%281%2C2%29",
                FilterTamper.withSelectAll("/rest/v1/t?a=eq.1&select=id&order=x%2Cy&&limit=5&b=in.%281%2C2%29"));
    }

    @Test
    public void theLastSelectWins() {
        assertEquals(T + "?select=id&select=*", FilterTamper.withSelectAll(T + "?select=id&select=a,b"));
        assertNull(FilterTamper.withSelectAll(T + "?select=a,b&select=*"));
    }

    @Test
    public void onlyTheLastSelectIsRewritten() {
        assertEquals(T + "?select=a,b&x=1&select=*", FilterTamper.withSelectAll(T + "?select=a,b&x=1&select=c"));
    }

    @Test
    public void anEncodedSelectKeyIsRecognised() {
        assertEquals(T + "?select=*", FilterTamper.withSelectAll(T + "?sel%65ct=id"));
    }

    // ---- selectedColumns ----

    @Test
    public void selectedColumnsIsEmptyWithoutSelect() {
        assertEquals(Collections.emptySet(), FilterTamper.selectedColumns(T));
        assertEquals(Collections.emptySet(), FilterTamper.selectedColumns(T + "?"));
        assertEquals(Collections.emptySet(), FilterTamper.selectedColumns(T + "?a=eq.1"));
        assertEquals(Collections.emptySet(), FilterTamper.selectedColumns(T + "?select="));
        assertEquals(Collections.emptySet(), FilterTamper.selectedColumns(null));
    }

    @Test
    public void selectedColumnsKeepOrderAndSkipStar() {
        Set<String> cols = FilterTamper.selectedColumns(T + "?select=id,*,total,id");
        assertEquals(l("id", "total"), new java.util.ArrayList<>(cols));
    }

    @Test
    public void aliasesAreStripped() {
        assertEquals(l("full_name", "b"),
                new java.util.ArrayList<>(FilterTamper.selectedColumns(T + "?select=name:full_name,a:b")));
    }

    @Test
    public void castsAreStrippedAndNotMistakenForAliases() {
        assertEquals(l("id"), new java.util.ArrayList<>(FilterTamper.selectedColumns(T + "?select=id::text")));
        assertEquals(l("id"), new java.util.ArrayList<>(FilterTamper.selectedColumns(T + "?select=x:id::text")));
        assertEquals(l("created_at"),
                new java.util.ArrayList<>(FilterTamper.selectedColumns(T + "?select=created_at::date")));
    }

    @Test
    public void jsonPathsAreStripped() {
        assertEquals(l("meta", "data"),
                new java.util.ArrayList<>(FilterTamper.selectedColumns(T + "?select=meta->a->>b,al:data->x::text")));
    }

    @Test
    public void embedsAndAggregatesAreSkipped() {
        assertEquals(l("id"),
                new java.util.ArrayList<>(FilterTamper.selectedColumns(
                        T + "?select=id,author:profiles!inner(name),...p(x),comments(count),amount.sum(),count()")));
    }

    @Test
    public void quotedColumnsAreUnquotedAndTheirCommasKept() {
        assertEquals(l("a,b", "c"),
                new java.util.ArrayList<>(FilterTamper.selectedColumns(T + "?select=%22a,b%22,c")));
        assertEquals(l("a:b"),
                new java.util.ArrayList<>(FilterTamper.selectedColumns(T + "?select=%22a:b%22")));
    }

    @Test
    public void selectedColumnsDecodePlusAndSpaces() {
        assertEquals(l("id", "total"),
                new java.util.ArrayList<>(FilterTamper.selectedColumns(T + "?select=id,+total")));
        assertEquals(l("first name"),
                new java.util.ArrayList<>(FilterTamper.selectedColumns(T + "?select=%22first+name%22")));
    }

    @Test
    public void nestedEmbedCommasDoNotLeakColumns() {
        assertEquals(l("x", "y"),
                new java.util.ArrayList<>(FilterTamper.selectedColumns(T + "?select=x,a(b,c(d,e),f),y")));
    }

    @Test
    public void selectedColumnsUseTheLastSelect() {
        assertEquals(l("c"),
                new java.util.ArrayList<>(FilterTamper.selectedColumns(T + "?select=a,b&select=c")));
    }

    // ---- eqFilters ----

    @Test
    public void eqFiltersMapTopLevelEqColumns() {
        Map<String, String> m = FilterTamper.eqFilters(T + "?select=id&user_id=eq.4f1c&status=eq.open&order=a");
        assertEquals(2, m.size());
        assertEquals("4f1c", m.get("user_id"));
        assertEquals("open", m.get("status"));
        assertEquals(l("user_id", "status"), new java.util.ArrayList<>(m.keySet()));
    }

    @Test
    public void eqFiltersIsEmptyWithoutQuery() {
        assertTrue(FilterTamper.eqFilters(T).isEmpty());
        assertTrue(FilterTamper.eqFilters(T + "?").isEmpty());
        assertTrue(FilterTamper.eqFilters(null).isEmpty());
    }

    @Test
    public void eqValuesLoseSurroundingQuotes() {
        Map<String, String> m = FilterTamper.eqFilters(T + "?name=eq.%22a%20b%22&k=eq.\"x\"&half=eq.\"x");
        assertEquals("a b", m.get("name"));
        assertEquals("x", m.get("k"));
        assertEquals("\"x", m.get("half"));
    }

    @Test
    public void eqValuesWithDotsAreKeptWhole() {
        assertEquals("a.b@c.d", FilterTamper.eqFilters(T + "?email=eq.a.b@c.d").get("email"));
        assertEquals("a.b@c.d", FilterTamper.eqFilters(T + "?email=eq.a.b%40c.d").get("email"));
        assertEquals("", FilterTamper.eqFilters(T + "?x=eq.").get("x"));
    }

    @Test
    public void eqFiltersDecodeKeysAndPlus() {
        Map<String, String> m = FilterTamper.eqFilters(T + "?user%5Fid=eq.1&n=eq.a+b");
        assertEquals("1", m.get("user_id"));
        assertEquals("a b", m.get("n"));
    }

    @Test
    public void notEqAndInAreNotEqFilters() {
        assertTrue(FilterTamper.eqFilters(T + "?a=not.eq.1&b=in.(1,2)&c=neq.1&d=gt.1&e=is.null&f=eqx.1").isEmpty());
    }

    @Test
    public void groupsAndEmbeddedKeysAreNotTopLevelEqFilters() {
        assertTrue(FilterTamper.eqFilters(
                T + "?and=(a.eq.1)&or=(a.eq.1)&not.and=(a.eq.1)&comments.status=eq.open&comments.or=(a.eq.1)").isEmpty());
    }

    @Test
    public void modifiersAreNotEqFilters() {
        assertTrue(FilterTamper.eqFilters(T + "?select=eq.1&order=eq.1&limit=eq.1&offset=eq.1&columns=eq.1").isEmpty());
    }

    @Test
    public void aRepeatedEqColumnKeepsTheLastValueAtTheFirstPosition() {
        Map<String, String> m = FilterTamper.eqFilters(T + "?a=eq.1&b=eq.2&a=eq.3");
        assertEquals("3", m.get("a"));
        assertEquals(l("a", "b"), new java.util.ArrayList<>(m.keySet()));
    }

    @Test
    public void eqFiltersSkipJunkParts() {
        Map<String, String> m = FilterTamper.eqFilters(T + "?&&=eq.1&flag&a=eq.1&");
        assertEquals(1, m.size());
        assertEquals("1", m.get("a"));
    }

    // ---- sensitive ----

    @Test
    public void sensitiveMatchesCaseInsensitivelyKeepingSpelling() {
        assertEquals(l("Password_Hash", "USER_EMAIL", "apiKey"),
                FilterTamper.sensitive(l("id", "Password_Hash", "USER_EMAIL", "total", "apiKey")));
    }

    @Test
    public void sensitiveCoversEveryListedFragment() {
        List<String> cols = l("password", "passwd", "pwd", "secret", "token", "api_key", "apikey", "private",
                "hash", "salt", "ssn", "bsn", "iban", "card", "cvv", "otp", "mfa", "stripe", "salary", "birth",
                "passport", "phone", "email", "address");
        assertEquals(cols, FilterTamper.sensitive(cols));
    }

    @Test
    public void sensitiveMatchesSubstrings() {
        assertEquals(l("date_of_birth", "billing_address_1", "mfa_secret"),
                FilterTamper.sensitive(l("date_of_birth", "billing_address_1", "mfa_secret", "id", "name")));
    }

    @Test
    public void sensitiveRemovesDuplicatesAndSkipsNulls() {
        assertEquals(l("email"), FilterTamper.sensitive(l("email", "email", null, "id")));
    }

    @Test
    public void sensitiveHandlesNullAndEmpty() {
        assertEquals(Collections.emptyList(), FilterTamper.sensitive(null));
        assertEquals(Collections.emptyList(), FilterTamper.sensitive(Collections.<String>emptyList()));
        assertEquals(Collections.emptyList(), FilterTamper.sensitive(l("id", "name", "total")));
    }

    // ---- null inputs ----

    @Test
    public void nullInputsNeverThrow() {
        assertFalse(FilterTamper.isTableRead(null, T));
        assertFalse(FilterTamper.isTableRead("GET", null));
        assertFalse(FilterTamper.isTableRead(null, null));
        assertEquals(Collections.emptyList(), FilterTamper.filters(null));
        assertNull(FilterTamper.withoutFilters(null));
        assertNull(FilterTamper.withSelectAll(null));
        assertTrue(FilterTamper.selectedColumns(null).isEmpty());
        assertTrue(FilterTamper.eqFilters(null).isEmpty());
        assertTrue(FilterTamper.sensitive(null).isEmpty());
    }
}
