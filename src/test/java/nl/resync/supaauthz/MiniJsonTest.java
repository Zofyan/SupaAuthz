package nl.resync.supaauthz;

import org.junit.Test;

import java.util.List;

import static org.junit.Assert.*;

public class MiniJsonTest {

    // ---- topLevel / topLevelString ---------------------------------------------------------------------

    @Test public void topLevelReturnsRawValueText() {
        assertEquals("\"x\"", MiniJson.topLevel("{\"a\":\"x\"}", "a"));
        assertEquals("12", MiniJson.topLevel("{\"a\":12}", "a"));
        assertEquals("true", MiniJson.topLevel("{\"a\":true}", "a"));
        assertEquals("{\"b\":1}", MiniJson.topLevel("{\"a\":{\"b\":1}}", "a"));
        assertEquals("[1,2]", MiniJson.topLevel("{\"a\":[1,2]}", "a"));
    }

    @Test public void topLevelIgnoresNestedKeyOfSameName() {
        String json = "{\"app_metadata\":{\"role\":\"admin\"},\"role\":\"authenticated\"}";
        assertEquals("authenticated", MiniJson.topLevelString(json, "role"));
    }

    @Test public void topLevelIgnoresNestedKeyInsideArray() {
        assertEquals("\"top\"", MiniJson.topLevel("{\"list\":[{\"k\":\"inner\"}],\"k\":\"top\"}", "k"));
    }

    @Test public void topLevelMissingKeyIsNull() { assertNull(MiniJson.topLevel("{\"a\":1}", "b")); }

    @Test public void topLevelOnlyNestedKeyIsNull() { assertNull(MiniJson.topLevel("{\"x\":{\"role\":\"a\"}}", "role")); }

    @Test public void topLevelToleratesWhitespace() {
        assertEquals("\"v\"", MiniJson.topLevel(" \n{ \"k\" :\n \"v\" , \"z\":1 }", "k"));
    }

    @Test public void topLevelKeyContainingBraceAndQuoteInValue() {
        String json = "{\"a\":\"} \\\" ,\\\"b\\\":1\",\"b\":2}";
        assertEquals("2", MiniJson.topLevel(json, "b"));
    }

    @Test public void topLevelStringNullForNonString() { assertNull(MiniJson.topLevelString("{\"a\":1}", "a")); }

    @Test public void topLevelStringEmptyString() { assertEquals("", MiniJson.topLevelString("{\"a\":\"\"}", "a")); }

    @Test public void topLevelStringUnescapesCommonEscapes() {
        assertEquals("a\"b\\c/d\ne\tf", MiniJson.topLevelString("{\"k\":\"a\\\"b\\\\c\\/d\\ne\\tf\"}", "k"));
    }

    @Test public void topLevelStringUnicodeEscape() {
        assertEquals("caf\u00e9", MiniJson.topLevelString("{\"k\":\"caf\\u00e9\"}", "k"));
    }

    @Test public void topLevelStringUppercaseHexUnicodeEscape() {
        assertEquals("\u00e9", MiniJson.topLevelString("{\"k\":\"\\u00E9\"}", "k"));
    }

    @Test public void topLevelStringUnicodeEscapeAtEndOfString() {
        assertEquals("x\u00e9", MiniJson.topLevelString("{\"k\":\"x\\u00e9\"}", "k"));
    }

    @Test public void topLevelStringUnicodeEscapeInKey() {
        assertEquals("1", MiniJson.topLevel("{\"caf\\u00e9\":1}", "caf\u00e9"));
    }

    @Test public void topLevelStringInvalidUnicodeEscapeDoesNotThrow() {
        assertNotNull(MiniJson.topLevelString("{\"k\":\"\\uZZZZ\"}", "k"));
    }

    @Test public void asStringUnquotes() { assertEquals("x", MiniJson.asString("\"x\"")); }
    @Test public void asStringNullForNonString() {
        assertNull(MiniJson.asString("12"));
        assertNull(MiniJson.asString(null));
        assertNull(MiniJson.asString("\""));
    }

    // ---- malformed input --------------------------------------------------------------------------------------

    @Test public void malformedInputReturnsNullWithoutThrowing() {
        String[] bad = {null, "", "   ", "[1,2]", "\"str\"", "{", "{\"a\"", "{\"a\":", "{\"a\":\"unterminated",
                "{a:1}", "{\"a\" 1}", "{\"a\":{\"b\":1", "not json", "{\"a\":[1,2"};
        for (String b : bad) {
            assertNull("input: " + b, MiniJson.topLevel(b, "a"));
            assertNull("input: " + b, MiniJson.topLevelString(b, "a"));
            assertNull("input: " + b, MiniJson.pathText(b, "a"));
        }
    }

    @Test public void arrayLengthMalformedIsMinusOne() {
        String[] bad = {null, "", "{}", "\"s\"", "[", "[1,2", "[\"unterminated", "[{\"a\":1", "abc"};
        for (String b : bad) assertEquals("input: " + b, -1, MiniJson.arrayLength(b));
    }

    // ---- arrayLength --------------------------------------------------------------------------------------------

    @Test public void arrayLengthEmpty() { assertEquals(0, MiniJson.arrayLength("[]")); }
    @Test public void arrayLengthEmptyWithSpaces() { assertEquals(0, MiniJson.arrayLength("  [ ]  ")); }
    @Test public void arrayLengthScalars() { assertEquals(3, MiniJson.arrayLength("[1,2,3]")); }
    @Test public void arrayLengthObjects() { assertEquals(2, MiniJson.arrayLength("[{\"a\":[1,2,3]},{\"b\":{}}]")); }
    @Test public void arrayLengthStringWithCommaAndBracket() { assertEquals(2, MiniJson.arrayLength("[\"a,]b\",\"c\"]")); }
    @Test public void arrayLengthNestedArraysCountOnce() { assertEquals(2, MiniJson.arrayLength("[[1,2],[3,4,5]]")); }
    @Test public void arrayLengthWithEscapedQuote() { assertEquals(1, MiniJson.arrayLength("[\"a\\\"]\"]")); }
    @Test public void arrayLengthNullsAndBooleans() { assertEquals(3, MiniJson.arrayLength("[null,true,false]")); }

    // ---- pathText -------------------------------------------------------------------------------------------------

    @Test public void pathTextNestedString() {
        assertEquals("o-1", MiniJson.pathText("{\"app_metadata\":{\"org_id\":\"o-1\"}}", "app_metadata.org_id"));
    }

    @Test public void pathTextTopLevelKey() { assertEquals("x", MiniJson.pathText("{\"org\":\"x\"}", "org")); }

    @Test public void pathTextNumberAsWritten() {
        assertEquals("42", MiniJson.pathText("{\"a\":{\"n\":42}}", "a.n"));
    }

    @Test public void pathTextBooleanAsWritten() { assertEquals("true", MiniJson.pathText("{\"a\":true}", "a")); }

    @Test public void pathTextArrayJoinedWithCommaSpace() {
        assertEquals("a, b", MiniJson.pathText("{\"orgs\":[\"a\",\"b\"]}", "orgs"));
    }

    @Test public void pathTextArrayKeepsCommaInsideString() {
        assertEquals("Acme, Inc, Beta", MiniJson.pathText("{\"o\":[\"Acme, Inc\",\"Beta\"]}", "o"));
    }

    @Test public void pathTextArrayOfNumbers() { assertEquals("1, 2", MiniJson.pathText("{\"o\":[1,2]}", "o")); }

    @Test public void pathTextArraySkipsNullsAndObjects() {
        assertEquals("a", MiniJson.pathText("{\"o\":[null,{\"x\":1},\"a\"]}", "o"));
    }

    @Test public void pathTextEmptyArrayIsNull() { assertNull(MiniJson.pathText("{\"o\":[]}", "o")); }

    @Test public void pathTextObjectIsNull() { assertNull(MiniJson.pathText("{\"a\":{\"b\":1}}", "a")); }

    @Test public void pathTextJsonNullIsNull() { assertNull(MiniJson.pathText("{\"a\":null}", "a")); }

    @Test public void pathTextMissingIsNull() {
        assertNull(MiniJson.pathText("{\"a\":{\"b\":1}}", "a.c"));
        assertNull(MiniJson.pathText("{\"a\":1}", "x.y.z"));
    }

    @Test public void pathTextThroughNonObjectIsNull() { assertNull(MiniJson.pathText("{\"a\":\"str\"}", "a.b")); }

    @Test public void pathTextBlankOrNullPathIsNull() {
        assertNull(MiniJson.pathText("{\"a\":1}", ""));
        assertNull(MiniJson.pathText("{\"a\":1}", "  "));
        assertNull(MiniJson.pathText("{\"a\":1}", null));
    }

    @Test public void pathTextTrimsPathAndKeys() {
        assertEquals("1", MiniJson.pathText("{\"a\":{\"b\":1}}", " a . b "));
    }

    @Test public void pathTextUnescapesStrings() {
        assertEquals("a\"b", MiniJson.pathText("{\"a\":\"a\\\"b\"}", "a"));
    }

    // ---- asStringArray ----------------------------------------------------------------------------------------------

    @Test public void asStringArrayStrings() {
        assertEquals(List.of("a", "b"), MiniJson.asStringArray("[\"a\",\"b\"]"));
    }

    @Test public void asStringArraySkipsNonStrings() {
        assertEquals(List.of("a"), MiniJson.asStringArray("[1,\"a\",null]"));
    }

    @Test public void asStringArrayNullForNonArray() {
        assertNull(MiniJson.asStringArray("\"a\""));
        assertNull(MiniJson.asStringArray(null));
    }

    @Test public void asStringArrayEmpty() { assertTrue(MiniJson.asStringArray("[]").isEmpty()); }
}
