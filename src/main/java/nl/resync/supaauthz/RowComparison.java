package nl.resync.supaauthz;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Compares two PostgREST response bodies as sets of rows, so a replay as
 * another user can be judged row by row instead of by whole body. Rows are
 * matched by their "id" column when every row of both sets has a unique
 * scalar id, otherwise by whole-row content as a multiset. Bodies that are not
 * row sets give null instead of an exception.
 */
final class RowComparison {

    static final int MAX_CHARS = 2_000_000;
    /** More rows than this are not compared: it runs per replay, inside Burp's heap. */
    static final int MAX_ROWS = 5_000;

    private static final String ID = "id";

    final List<Map<String, Object>> baseline;
    final List<Map<String, Object>> other;
    final String keyColumn;
    final int sharedExact;
    final int sharedByKey;
    final List<Map<String, Object>> otherOnly;

    private RowComparison(List<Map<String, Object>> baseline, List<Map<String, Object>> other,
                          String keyColumn, int sharedExact, int sharedByKey,
                          List<Map<String, Object>> otherOnly) {
        this.baseline = baseline;
        this.other = other;
        this.keyColumn = keyColumn;
        this.sharedExact = sharedExact;
        this.sharedByKey = sharedByKey;
        this.otherOnly = otherOnly;
    }

    boolean keyed() { return keyColumn != null; }

    /** Rows of the other response that the baseline also has, exactly or by key. */
    int visible() { return sharedExact + sharedByKey; }

    /** Compares two bodies; null when either is not a row set. */
    static RowComparison of(String baselineBody, String otherBody) {
        List<Map<String, Object>> b = rows(baselineBody);
        List<Map<String, Object>> o = rows(otherBody);
        if (b == null || o == null) return null;

        List<String> bIds = ids(b);
        List<String> oIds = ids(o);
        boolean keyed = !(b.isEmpty() && o.isEmpty()) && bIds != null && oIds != null;

        int exact = 0;
        int byKey = 0;
        List<Map<String, Object>> only = new ArrayList<>();

        if (keyed) {
            Map<String, String> otherById = new HashMap<>();
            for (int i = 0; i < o.size(); i++) {
                otherById.put(oIds.get(i), Json.canonical(o.get(i)));
            }
            Set<String> baselineIds = new LinkedHashSet<>(bIds);
            for (int i = 0; i < b.size(); i++) {
                String theirs = otherById.get(bIds.get(i));
                if (theirs == null) continue;
                if (theirs.equals(Json.canonical(b.get(i)))) exact++;
                else byKey++;
            }
            for (int i = 0; i < o.size(); i++) {
                if (!baselineIds.contains(oIds.get(i))) only.add(o.get(i));
            }
        } else {
            Map<String, Integer> pool = new HashMap<>();
            for (Map<String, Object> row : b) pool.merge(Json.canonical(row), 1, Integer::sum);
            for (Map<String, Object> row : o) {
                String c = Json.canonical(row);
                Integer left = pool.get(c);
                if (left != null && left > 0) {
                    pool.put(c, left - 1);
                    exact++;
                } else {
                    only.add(row);
                }
            }
        }
        return new RowComparison(b, o, keyed ? ID : null, exact, byKey,
                Collections.unmodifiableList(only));
    }

    /**
     * The rows of a body: a JSON array of objects, or one object as a single
     * row. Null for anything else, including invalid or oversized bodies.
     */
    static List<Map<String, Object>> rows(String body) {
        if (body == null || body.length() > MAX_CHARS) return null;
        Object v = Json.parse(body.trim());
        if (v instanceof Map) {
            List<Map<String, Object>> one = new ArrayList<>();
            one.add(asRow(v));
            return Collections.unmodifiableList(one);
        }
        if (v instanceof List) {
            List<?> items = (List<?>) v;
            if (items.size() > MAX_ROWS) return null;
            List<Map<String, Object>> out = new ArrayList<>(items.size());
            for (Object item : items) {
                if (!(item instanceof Map)) return null;
                out.add(asRow(item));
            }
            return Collections.unmodifiableList(out);
        }
        return null;
    }

    /** Union of the top-level keys of the rows, in first-seen order. */
    static Set<String> columns(List<Map<String, Object>> rows) {
        Set<String> cols = new LinkedHashSet<>();
        if (rows != null) {
            for (Map<String, Object> row : rows) cols.addAll(row.keySet());
        }
        return cols;
    }

    /** Canonical ids of every row, or null if any is missing, non-scalar or repeated. */
    private static List<String> ids(List<Map<String, Object>> rows) {
        List<String> out = new ArrayList<>(rows.size());
        Set<String> seen = new LinkedHashSet<>();
        for (Map<String, Object> row : rows) {
            Object id = row.get(ID);
            if (!(id instanceof String || id instanceof Json.Num || id instanceof Boolean)) return null;
            String c = Json.canonical(id);
            if (!seen.add(c)) return null;
            out.add(c);
        }
        return out;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> asRow(Object parsedObject) {
        return (Map<String, Object>) parsedObject;
    }
}
