package nl.resync.supaauthz;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.Test;

public class JsonTest {

    private static String nested(int depth) {
        return "[".repeat(depth) + "]".repeat(depth);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> obj(String json) {
        Object v = Json.parse(json);
        assertTrue("expected object for " + json, v instanceof LinkedHashMap);
        return (Map<String, Object>) v;
    }

    @Test
    public void everyScalarTypeParses() {
        assertEquals("abc", Json.parse("\"abc\""));
        assertEquals(new Json.Num("12"), Json.parse("12"));
        assertEquals(Boolean.TRUE, Json.parse("true"));
        assertEquals(Boolean.FALSE, Json.parse("false"));
        assertSame(Json.NULL, Json.parse("null"));
    }

    @Test
    public void sentinelsPrintReadably() {
        assertEquals("null", Json.NULL.toString());
        assertNotEquals(Json.NULL, Json.INVALID);
    }

    @Test
    public void objectsKeepInsertionOrderAndArraysParseToLists() {
        Object v = Json.parse("{\"b\":1,\"a\":[1,\"x\",null]}");
        assertTrue(v instanceof LinkedHashMap);
        assertEquals("[b, a]", ((Map<?, ?>) v).keySet().toString());
        Object arr = ((Map<?, ?>) v).get("a");
        assertTrue(arr instanceof ArrayList);
        assertEquals(3, ((List<?>) arr).size());
        assertSame(Json.NULL, ((List<?>) arr).get(2));
    }

    @Test
    public void nestedStructuresParse() {
        Map<String, Object> m = obj("{\"a\":{\"b\":[{\"c\":true}]}}");
        Map<?, ?> a = (Map<?, ?>) m.get("a");
        List<?> b = (List<?>) a.get("b");
        assertEquals(Boolean.TRUE, ((Map<?, ?>) b.get(0)).get("c"));
    }

    @Test
    public void emptyContainersParse() {
        assertTrue(((List<?>) Json.parse("[]")).isEmpty());
        assertTrue(((Map<?, ?>) Json.parse("{ }")).isEmpty());
    }

    @Test
    public void surroundingWhitespaceIsAllowed() {
        assertEquals(Boolean.TRUE, Json.parse(" \t\r\n true \n"));
        assertEquals(2, ((List<?>) Json.parse(" [ 1 , 2 ] ")).size());
        assertEquals("1", obj(" { \"a\" : 1 } ").get("a").toString());
    }

    @Test
    public void stringEscapesAreUnescaped() {
        assertEquals("a\"b\\c/d\b\f\n\r\t", Json.parse("\"a\\\"b\\\\c\\/d\\b\\f\\n\\r\\t\""));
        assertEquals("\u00e9", Json.parse("\"\\u00e9\""));
        assertEquals("\u00e9", Json.parse("\"\u00e9\""));
        assertEquals("\u00E9", Json.parse("\"\\u00E9\""));
    }

    @Test
    public void surrogatePairsBecomeOneCodePoint() {
        String s = (String) Json.parse("\"\\ud83d\\ude00\"");
        assertEquals(1, s.codePointCount(0, s.length()));
        assertEquals(0x1F600, s.codePointAt(0));
    }

    @Test
    public void duplicateKeysKeepTheLastValue() {
        Map<String, Object> m = obj("{\"a\":1,\"b\":2,\"a\":3}");
        assertEquals(2, m.size());
        assertEquals(new Json.Num("3"), m.get("a"));
    }

    @Test
    public void numbersAreKeptAsWritten() {
        assertEquals("-0", ((Json.Num) Json.parse("-0")).literal);
        assertEquals("1.50", Json.parse("1.50").toString());
        assertEquals("1E3", Json.parse("1E3").toString());
        assertEquals("-12.5e-3", Json.parse("-12.5e-3").toString());
    }

    @Test
    public void numbersEqualByValue() {
        assertEquals(Json.parse("1"), Json.parse("1.0"));
        assertEquals(Json.parse("1"), Json.parse("1e0"));
        assertEquals(Json.parse("1.50"), Json.parse("1.5"));
        assertEquals(Json.parse("1E3"), Json.parse("1000"));
        assertEquals(Json.parse("-0"), Json.parse("0"));
        assertEquals(Json.parse("1.50").hashCode(), Json.parse("1.5").hashCode());
        assertNotEquals(Json.parse("1"), Json.parse("2"));
        assertNotEquals(Json.parse("1"), "1");
    }

    @Test
    public void hugeExponentsDoNotHangOrAllocate() {
        long t = System.nanoTime();
        Object a = Json.parse("1e999999999");
        Object b = Json.parse("1e999999999");
        Object c = Json.parse("1E+0000000000000000000000000002");
        assertTrue(a instanceof Json.Num);
        assertEquals(a, b);
        assertEquals(a.hashCode(), b.hashCode());
        assertNotEquals(a, Json.parse("1e999999998"));
        assertEquals(Json.parse("100"), c);
        assertEquals("1e999999999", Json.canonical(a));
        assertTrue("took too long", System.nanoTime() - t < 2_000_000_000L);
    }

    @Test
    public void malformedNumbersAreInvalid() {
        for (String s : new String[] {"01", "1.", ".5", "-", "+1", "1e", "1e+", "--1", "0x10", "1.2.3", "NaN", "Infinity"}) {
            assertSame(s, Json.INVALID, Json.parse(s));
        }
    }

    @Test
    public void nullAndEmptyInputAreInvalid() {
        assertSame(Json.INVALID, Json.parse(null));
        assertSame(Json.INVALID, Json.parse(""));
        assertSame(Json.INVALID, Json.parse("   "));
    }

    @Test
    public void trailingGarbageIsInvalid() {
        assertSame(Json.INVALID, Json.parse("1 2"));
        assertSame(Json.INVALID, Json.parse("{} x"));
        assertSame(Json.INVALID, Json.parse("[1]]"));
        assertSame(Json.INVALID, Json.parse("{}{}"));
        assertSame(Json.INVALID, Json.parse("truex"));
    }

    @Test
    public void unterminatedStructuresAreInvalid() {
        for (String s : new String[] {"[", "[1", "[1,", "{", "{\"a\"", "{\"a\":", "{\"a\":1", "{\"a\":1,", "\"abc", "tru", "nul"}) {
            assertSame(s, Json.INVALID, Json.parse(s));
        }
    }

    @Test
    public void badEscapesAreInvalid() {
        for (String s : new String[] {"\"\\x\"", "\"\\u12\"", "\"\\u12g4\"", "\"\\", "\"\\u\"", "\"a\nb\"", "\"a\tb\""}) {
            assertSame(s, Json.INVALID, Json.parse(s));
        }
    }

    @Test
    public void trailingCommasAndStructuralMistakesAreInvalid() {
        for (String s : new String[] {"[1,]", "{\"a\":1,}", "[,1]", "[1 2]", "{a:1}", "{\"a\" 1}", "{\"a\":}", "{1:2}", "['a']", "[1,,2]"}) {
            assertSame(s, Json.INVALID, Json.parse(s));
        }
    }

    @Test
    public void depth200ParsesAndDepth201IsInvalid() {
        assertTrue(Json.parse(nested(200)) instanceof List);
        assertSame(Json.INVALID, Json.parse(nested(201)));
        String objects = "{\"a\":".repeat(200) + "1" + "}".repeat(200);
        assertTrue(Json.parse(objects) instanceof Map);
        assertSame(Json.INVALID, Json.parse("{\"a\":".repeat(201) + "1" + "}".repeat(201)));
    }

    @Test
    public void absurdlyDeepInputDoesNotOverflowTheStack() {
        assertSame(Json.INVALID, Json.parse("[".repeat(1_000_000)));
    }

    @Test
    public void canonicalIgnoresKeyOrderAndWhitespace() {
        String a = Json.canonical(Json.parse("{\"b\": 1, \"a\": {\"y\":1,\"x\":2}}"));
        String b = Json.canonical(Json.parse("{\"a\":{\"x\":2,\"y\":1},\"b\":1}"));
        assertEquals(a, b);
        assertEquals("{\"a\":{\"x\":2,\"y\":1},\"b\":1}", a);
    }

    @Test
    public void canonicalKeepsArrayOrder() {
        assertNotEquals(Json.canonical(Json.parse("[1,2]")), Json.canonical(Json.parse("[2,1]")));
        assertEquals("[1,2]", Json.canonical(Json.parse("[ 1 , 2 ]")));
    }

    @Test
    public void canonicalNormalisesNumbers() {
        assertEquals(Json.canonical(Json.parse("1.0")), Json.canonical(Json.parse("1")));
        assertEquals(Json.canonical(Json.parse("1e0")), Json.canonical(Json.parse("1")));
        assertEquals(Json.canonical(Json.parse("-0")), Json.canonical(Json.parse("0")));
        assertNotEquals(Json.canonical(Json.parse("1")), Json.canonical(Json.parse("\"1\"")));
    }

    @Test
    public void canonicalWritesNullBooleansAndInvalid() {
        assertEquals("null", Json.canonical(Json.NULL));
        assertEquals("[true,false,null]", Json.canonical(Json.parse("[true, false, null]")));
        assertEquals("", Json.canonical(Json.INVALID));
    }

    @Test
    public void canonicalEscapesQuotesBackslashesAndControlCharacters() {
        Object v = Json.parse("\"a\\\"b\\\\c\\n\\t\\u0001\\u001f\"");
        assertEquals("\"a\\\"b\\\\c\\n\\t\\u0001\\u001f\"", Json.canonical(v));
        assertEquals("{\"k\\\"\":\"v\"}", Json.canonical(Json.parse("{\"k\\\"\":\"v\"}")));
    }

    @Test
    public void canonicalTextParsesBackToTheSameCanonicalText() {
        String src = "{\"z\":[1.50,{\"q\":\"\\u00e9\\n\"}],\"a\":null}";
        String once = Json.canonical(Json.parse(src));
        assertEquals(once, Json.canonical(Json.parse(once)));
    }

    @Test
    public void textGivesScalarsAsPlainText() {
        assertEquals("hi", Json.text("hi"));
        assertEquals("1.50", Json.text(Json.parse("1.50")));
        assertEquals("true", Json.text(Boolean.TRUE));
        assertEquals("false", Json.text(Boolean.FALSE));
    }

    @Test
    public void textIsNullForNonScalars() {
        assertNull(Json.text(Json.NULL));
        assertNull(Json.text(Json.INVALID));
        assertNull(Json.text(Json.parse("{}")));
        assertNull(Json.text(Json.parse("[]")));
        assertNull(Json.text(null));
    }

    @Test
    public void parsedValuesAreNotSharedBetweenCalls() {
        Map<String, Object> a = obj("{\"a\":1}");
        a.put("b", "x");
        assertFalse(obj("{\"a\":1}").containsKey("b"));
    }
}
