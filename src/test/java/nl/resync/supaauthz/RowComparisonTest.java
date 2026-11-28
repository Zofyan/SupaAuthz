package nl.resync.supaauthz;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.Test;

public class RowComparisonTest {

    private static RowComparison cmp(String a, String b) {
        RowComparison c = RowComparison.of(a, b);
        assertNotNull(c);
        return c;
    }

    private static String ids(String body, RowComparison c) {
        StringBuilder sb = new StringBuilder();
        for (Map<String, Object> r : c.otherOnly) sb.append(Json.text(r.get("id"))).append(' ');
        return sb.toString().trim();
    }

    @Test
    public void identicalSetsAreAllSharedExactly() {
        String body = "[{\"id\":1,\"n\":\"a\"},{\"id\":2,\"n\":\"b\"}]";
        RowComparison c = cmp(body, body);
        assertTrue(c.keyed());
        assertEquals("id", c.keyColumn);
        assertEquals(2, c.sharedExact);
        assertEquals(0, c.sharedByKey);
        assertEquals(2, c.visible());
        assertTrue(c.otherOnly.isEmpty());
        assertEquals(2, c.baseline.size());
        assertEquals(2, c.other.size());
    }

    @Test
    public void disjointKeyedSetsShareNothing() {
        RowComparison c = cmp("[{\"id\":1},{\"id\":2}]", "[{\"id\":3},{\"id\":4}]");
        assertTrue(c.keyed());
        assertEquals(0, c.visible());
        assertEquals(2, c.otherOnly.size());
    }

    @Test
    public void partialOverlapKeyedCountsExactByKeyAndOtherOnly() {
        String base = "[{\"id\":1,\"v\":\"a\"},{\"id\":2,\"v\":\"b\"},{\"id\":3,\"v\":\"c\"},{\"id\":4,\"v\":\"d\"},{\"id\":5,\"v\":\"e\"}]";
        String other = "[{\"id\":1,\"v\":\"a\"},{\"id\":3,\"v\":\"CHANGED\"},{\"id\":5,\"v\":\"e\"},{\"id\":6,\"v\":\"f\"},{\"id\":7,\"v\":\"g\"},{\"id\":8,\"v\":\"h\"}]";
        RowComparison c = cmp(base, other);
        assertTrue(c.keyed());
        assertEquals(2, c.sharedExact);
        assertEquals(1, c.sharedByKey);
        assertEquals(3, c.visible());
        assertEquals(3, c.otherOnly.size());
        assertEquals("6 7 8", ids(other, c));
    }

    @Test
    public void keyOrderAndWhitespaceDifferencesStillCountAsExact() {
        RowComparison c = cmp("[{\"id\":1,\"a\":1,\"b\":[1,2]}]", "[ { \"b\" : [1, 2], \"a\": 1, \"id\": 1 } ]");
        assertEquals(1, c.sharedExact);
        assertEquals(0, c.sharedByKey);
    }

    @Test
    public void aRowWithTheSameIdButOtherContentIsSharedByKey() {
        RowComparison c = cmp("[{\"id\":1,\"secret\":\"x\"}]", "[{\"id\":1,\"secret\":null}]");
        assertTrue(c.keyed());
        assertEquals(0, c.sharedExact);
        assertEquals(1, c.sharedByKey);
        assertEquals(1, c.visible());
        assertTrue(c.otherOnly.isEmpty());
    }

    @Test
    public void otherOnlyKeepsTheOriginalOrder() {
        RowComparison c = cmp("[{\"id\":2}]", "[{\"id\":9},{\"id\":2},{\"id\":1},{\"id\":5}]");
        assertEquals("9 1 5", ids("", c));
    }

    @Test
    public void unkeyedPartialOverlapMatchesWholeRows() {
        RowComparison c = cmp("[{\"a\":1},{\"a\":2},{\"a\":3}]", "[{\"a\":3},{\"a\":9},{\"a\":1}]");
        assertFalse(c.keyed());
        assertNull(c.keyColumn);
        assertEquals(2, c.sharedExact);
        assertEquals(0, c.sharedByKey);
        assertEquals(1, c.otherOnly.size());
        assertEquals("9", Json.text(c.otherOnly.get(0).get("a")));
    }

    @Test
    public void unkeyedMatchingIsAMultiset() {
        RowComparison c = cmp("[{\"a\":1},{\"a\":1},{\"a\":2}]", "[{\"a\":1},{\"a\":2},{\"a\":2},{\"a\":1},{\"a\":1}]");
        assertFalse(c.keyed());
        assertEquals(3, c.sharedExact);
        assertEquals(2, c.otherOnly.size());
        assertEquals("1", Json.text(c.otherOnly.get(1).get("a")));
        assertEquals("2", Json.text(c.otherOnly.get(0).get("a")));
    }

    @Test
    public void aMissingIdInOneRowMakesTheComparisonUnkeyed() {
        RowComparison c = cmp("[{\"id\":1},{\"x\":2}]", "[{\"id\":1},{\"x\":2}]");
        assertFalse(c.keyed());
        assertEquals(2, c.sharedExact);
    }

    @Test
    public void aMissingIdOnTheOtherSideMakesTheComparisonUnkeyed() {
        assertFalse(cmp("[{\"id\":1}]", "[{\"id\":1},{\"x\":2}]").keyed());
    }

    @Test
    public void duplicateIdsMakeTheComparisonUnkeyed() {
        RowComparison c = cmp("[{\"id\":1,\"v\":1},{\"id\":1,\"v\":2}]", "[{\"id\":1,\"v\":2}]");
        assertFalse(c.keyed());
        assertEquals(1, c.sharedExact);
        assertEquals(0, c.sharedByKey);
        assertTrue(c.otherOnly.isEmpty());
    }

    @Test
    public void duplicateIdsOnlyInTheOtherSetAlsoMakeItUnkeyed() {
        assertFalse(cmp("[{\"id\":1}]", "[{\"id\":1},{\"id\":1}]").keyed());
    }

    @Test
    public void aNullIdMakesTheComparisonUnkeyed() {
        assertFalse(cmp("[{\"id\":null}]", "[{\"id\":null}]").keyed());
    }

    @Test
    public void objectAndArrayIdsMakeTheComparisonUnkeyed() {
        assertFalse(cmp("[{\"id\":[1]}]", "[{\"id\":[1]}]").keyed());
        assertFalse(cmp("[{\"id\":{\"a\":1}}]", "[{\"id\":{\"a\":1}}]").keyed());
    }

    @Test
    public void stringAndBooleanIdsAreKeys() {
        assertTrue(cmp("[{\"id\":\"u-1\"},{\"id\":\"u-2\"}]", "[{\"id\":\"u-2\"}]").keyed());
        assertTrue(cmp("[{\"id\":true}]", "[{\"id\":true}]").keyed());
    }

    @Test
    public void numericIdsMatchRegardlessOfSpelling() {
        RowComparison c = cmp("[{\"id\":1,\"v\":\"a\"}]", "[{\"id\":1.0,\"v\":\"a\"}]");
        assertTrue(c.keyed());
        assertEquals(1, c.sharedExact);
        assertTrue(c.otherOnly.isEmpty());
    }

    @Test
    public void aStringIdAndANumericIdAreDifferentKeys() {
        RowComparison c = cmp("[{\"id\":1}]", "[{\"id\":\"1\"}]");
        assertTrue(c.keyed());
        assertEquals(0, c.visible());
        assertEquals(1, c.otherOnly.size());
    }

    @Test
    public void singleObjectBodiesAreOneRow() {
        RowComparison c = cmp("{\"id\":1,\"a\":\"x\"}", "{\"id\":1,\"a\":\"x\"}");
        assertEquals(1, c.baseline.size());
        assertTrue(c.keyed());
        assertEquals(1, c.sharedExact);
    }

    @Test
    public void aSingleObjectCanBeComparedWithAnArray() {
        RowComparison c = cmp("[{\"id\":1,\"a\":1},{\"id\":2,\"a\":2}]", "{\"id\":2,\"a\":2}");
        assertTrue(c.keyed());
        assertEquals(1, c.sharedExact);
        assertTrue(c.otherOnly.isEmpty());
    }

    @Test
    public void anEmptyOtherSetSharesNothingAndKeysOffTheBaseline() {
        RowComparison c = cmp("[{\"id\":1}]", "[]");
        assertTrue(c.keyed());
        assertEquals(0, c.visible());
        assertTrue(c.otherOnly.isEmpty());
    }

    @Test
    public void anEmptyBaselineMakesEveryOtherRowOtherOnly() {
        RowComparison c = cmp("[]", "[{\"id\":1},{\"id\":2}]");
        assertTrue(c.keyed());
        assertEquals(0, c.visible());
        assertEquals(2, c.otherOnly.size());
    }

    @Test
    public void anEmptySetWithAnUnkeyableOtherSideIsUnkeyed() {
        RowComparison c = cmp("[]", "[{\"a\":1}]");
        assertFalse(c.keyed());
        assertEquals(1, c.otherOnly.size());
    }

    @Test
    public void twoEmptySetsAreUnkeyedAndShareNothing() {
        RowComparison c = cmp("[]", " [ ] ");
        assertFalse(c.keyed());
        assertEquals(0, c.visible());
        assertTrue(c.otherOnly.isEmpty());
        assertTrue(c.baseline.isEmpty());
    }

    @Test
    public void bodiesThatAreNotRowSetsGiveNull() {
        String good = "[{\"id\":1}]";
        for (String bad : new String[] {"", "   ", "null", "3", "\"s\"", "true", "[1,2]", "[{},1]", "[null]", "[[]]", "not json", "{\"a\":", null}) {
            assertNull("rows(" + bad + ")", RowComparison.rows(bad));
            assertNull("of(bad, good)", RowComparison.of(bad, good));
            assertNull("of(good, bad)", RowComparison.of(good, bad));
        }
    }

    @Test
    public void aBodyOverTheSizeLimitIsNotARowSet() {
        String big = "[]" + " ".repeat(RowComparison.MAX_CHARS);
        assertEquals(RowComparison.MAX_CHARS + 2, big.length());
        assertNull(RowComparison.rows(big));
        assertNull(RowComparison.of(big, "[]"));
        assertNull(RowComparison.of("[]", big));
    }

    @Test
    public void aBodyExactlyAtTheLimitIsStillParsed() {
        String atLimit = "[]" + " ".repeat(RowComparison.MAX_CHARS - 2);
        assertNotNull(RowComparison.rows(atLimit));
    }

    @Test
    public void surroundingWhitespaceInABodyIsIgnored() {
        assertEquals(1, RowComparison.rows("\n  [{\"a\":1}]\r\n").size());
    }

    @Test
    public void differingNestedEmbeddedArraysAreSharedByKey() {
        String base = "[{\"id\":1,\"items\":[{\"sku\":\"a\"},{\"sku\":\"b\"}],\"owner\":{\"name\":\"x\"}}]";
        String other = "[{\"id\":1,\"items\":[{\"sku\":\"a\"}],\"owner\":{\"name\":\"x\"}}]";
        RowComparison c = cmp(base, other);
        assertTrue(c.keyed());
        assertEquals(0, c.sharedExact);
        assertEquals(1, c.sharedByKey);
    }

    @Test
    public void identicalNestedContentWithReorderedKeysIsExact() {
        String base = "[{\"id\":1,\"o\":{\"a\":1,\"b\":[1,2]}}]";
        String other = "[{\"o\":{\"b\":[1,2],\"a\":1.0},\"id\":1}]";
        assertEquals(1, cmp(base, other).sharedExact);
    }

    @Test
    public void nestedArrayOrderMatters() {
        RowComparison c = cmp("[{\"id\":1,\"t\":[1,2]}]", "[{\"id\":1,\"t\":[2,1]}]");
        assertEquals(1, c.sharedByKey);
    }

    @Test
    public void columnsAreTheInsertionOrderedUnionOfTopLevelKeys() {
        List<Map<String, Object>> rows = RowComparison.rows("[{\"id\":1,\"b\":{\"nested\":1}},{\"c\":1,\"id\":2},{\"a\":1}]");
        assertEquals("[id, b, c, a]", new ArrayList<>(RowComparison.columns(rows)).toString());
    }

    @Test
    public void columnsOfNothingAreEmpty() {
        assertTrue(RowComparison.columns(RowComparison.rows("[]")).isEmpty());
        assertTrue(RowComparison.columns(null).isEmpty());
    }

    @Test
    public void returnedListsAreUnmodifiable() {
        RowComparison c = cmp("[{\"id\":1}]", "[{\"id\":1},{\"id\":2}]");
        Map<String, Object> extra = new HashMap<>();
        assertImmutable(c.baseline, extra);
        assertImmutable(c.other, extra);
        assertImmutable(c.otherOnly, extra);
        assertImmutable(RowComparison.rows("{\"a\":1}"), extra);
        assertImmutable(RowComparison.rows("[{\"a\":1}]"), extra);
    }

    private static void assertImmutable(List<Map<String, Object>> list, Map<String, Object> extra) {
        try {
            list.add(extra);
            throw new AssertionError("list was modifiable");
        } catch (UnsupportedOperationException expected) {
            // good
        }
    }
}
