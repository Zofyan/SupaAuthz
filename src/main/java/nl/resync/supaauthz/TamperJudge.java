package nl.resync.supaauthz;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Judges what came back when a user's own table read was sent again with the
 * app's query loosened: the filters removed, or the column list widened to *.
 *
 * The app's query is not access control. If "?user_id=eq.me" is all that keeps
 * other users' rows out of the response, RLS is missing or too wide, and a
 * replay as another identity only shows that for identities SupaAuthz knows.
 * Removing the filter shows it for everyone's rows.
 *
 * What the tool cannot know is whether rows of other users are meant to be
 * readable (a feed, colleagues in the same organisation). It reports them as
 * VULNERABLE and says so; marking the table intended public downgrades it.
 */
final class TamperJudge {

    /** Column names listed in an explanation before it says "and N more". */
    private static final int MAX_LISTED = 12;

    private TamperJudge() {}

    static final class Result {
        final Verdict verdict;
        /** The second half of the explanation sentence: what the tampered request got. */
        final String text;

        Result(Verdict verdict, String text) {
            this.verdict = verdict;
            this.text = text;
        }
    }

    /**
     * The same read without its filters.
     *
     * @param ownerBody    what the app's own request returned
     * @param tamperedBody what the request without filters returned (2xx)
     * @param ownerSub     user id of the session that sent both
     * @param otherSubs    user ids of the other known identities
     * @param eqFilters    the removed col=eq.value filters (FilterTamper.eqFilters)
     * @param limit        the limit the request without filters was sent with
     */
    static Result noFilters(String ownerBody, String tamperedBody, String ownerSub,
                            Collection<String> otherSubs, Map<String, String> eqFilters, int limit) {
        RowComparison rows = RowComparison.of(ownerBody, tamperedBody);
        if (rows == null) {
            return new Result(Verdict.INFO, "the response could not be read as rows, so nothing was compared.");
        }
        List<Map<String, Object>> extra = rows.otherOnly;
        int shown = rows.other.size();
        // A full page shows the first rows only: other users' rows may come after them.
        boolean full = shown >= limit;
        String fullPage = "it returned a full page of " + count(shown, "row") + " without one that is provably another user's, "
                + "but there may be more rows after these, so nothing is proven. Send it by hand with a higher limit or another order.";
        if (extra.isEmpty()) {
            if (full) return new Result(Verdict.REVIEW, fullPage);
            return new Result(Verdict.SECURE, "it returned " + count(shown, "row")
                    + " and none that the app's own query did not return, so the filters are not what keeps other rows out.");
        }

        Set<String> ownerCols = ownerColumns(rows.baseline, ownerSub, eqFilters);
        int foreign = 0;
        int unknown = 0;
        String via = null;
        for (Map<String, Object> row : extra) {
            String col = foreignBy(row, ownerCols, ownerSub, otherSubs);
            if (col != null) {
                foreign++;
                if (via == null) via = col;
            } else if (!ownedBy(row, ownerCols, ownerSub)) {
                unknown++;
            }
        }
        String more = count(extra.size(), "row") + " the app's query did not return";
        if (foreign > 0) {
            return new Result(Verdict.VULNERABLE, "it returned " + more + ", " + foreign + " of them belonging to other users ("
                    + via + " is not this user's id). RLS lets this user read them; only the app's filter kept them out. "
                    + "If these rows are meant to be readable (a feed, shared organisation data), mark the table intended public.");
        }
        if (unknown > 0) {
            return new Result(Verdict.REVIEW, "it returned " + more + (ownerCols.isEmpty()
                    ? ", and no column ties rows to a user, so check by hand whose rows these are."
                    : ", " + unknown + " of them without a user in " + String.join("/", ownerCols)
                    + ", so check by hand whether this user should see them."));
        }
        if (full) return new Result(Verdict.REVIEW, fullPage);
        return new Result(Verdict.SECURE, "it returned " + more + ", all of them this user's own ("
                + String.join("/", ownerCols) + "), so RLS still limits the table to the user.");
    }

    /**
     * The same read with select=*.
     *
     * @param requested real column names the app's select asked for (FilterTamper.selectedColumns),
     *                  so a renamed column (alias:col) is not reported as new
     */
    static Result selectAll(String ownerBody, String tamperedBody, Set<String> requested) {
        RowComparison rows = RowComparison.of(ownerBody, tamperedBody);
        if (rows == null) {
            return new Result(Verdict.INFO, "the response could not be read as rows, so nothing was compared.");
        }
        if (rows.other.isEmpty()) {
            return new Result(Verdict.INFO, "it returned no rows, so there were no columns to look at.");
        }
        Set<String> extra = new LinkedHashSet<>(RowComparison.columns(rows.other));
        extra.removeAll(RowComparison.columns(rows.baseline));
        extra.removeAll(requested);
        if (extra.isEmpty()) {
            return new Result(Verdict.SECURE, "it returned no columns beyond the ones the app asks for.");
        }
        List<String> sensitive = FilterTamper.sensitive(extra);
        String list = count(extra.size(), "column") + " the app does not ask for: " + listed(extra);
        if (!sensitive.isEmpty()) {
            return new Result(Verdict.REVIEW, "it also returned " + list + ". These look sensitive: "
                    + listed(sensitive) + ". RLS hides rows, not columns, so check whether this user should be able to read them.");
        }
        return new Result(Verdict.INFO, "it also returned " + list + ". None looks sensitive by name; RLS hides rows, not columns.");
    }

    // ---- whose row is it ---------------------------------------------------

    /**
     * Columns that hold the row's user: a removed filter col=eq.<own id>, or a
     * column that holds this user's id in every row the app's query returned.
     */
    static Set<String> ownerColumns(List<Map<String, Object>> baseline, String ownerSub, Map<String, String> eqFilters) {
        Set<String> cols = new LinkedHashSet<>();
        if (ownerSub == null || ownerSub.isEmpty()) return cols;
        if (eqFilters != null) {
            for (Map.Entry<String, String> e : eqFilters.entrySet()) {
                if (ownerSub.equalsIgnoreCase(e.getValue())) cols.add(e.getKey());
            }
        }
        if (!baseline.isEmpty()) {
            for (String col : RowComparison.columns(baseline)) {
                boolean all = true;
                for (Map<String, Object> row : baseline) {
                    if (!ownerSub.equalsIgnoreCase(Json.text(row.get(col)))) { all = false; break; }
                }
                if (all) cols.add(col);
            }
        }
        return cols;
    }

    /**
     * The column that shows the row is someone else's, or null. With a user
     * column: it holds another id. Without one: the row names another known
     * identity. Either way a row that names this user anywhere is not foreign.
     */
    private static String foreignBy(Map<String, Object> row, Set<String> ownerCols, String ownerSub,
                                    Collection<String> otherSubs) {
        if (!ownerCols.isEmpty()) {
            // A row that names this user anywhere (sender of a message whose recipient
            // is someone else) is theirs to see: not foreign.
            for (Object value : row.values()) {
                if (ownerSub.equalsIgnoreCase(Json.text(value))) return null;
            }
            for (String col : ownerCols) {
                String v = Json.text(row.get(col));
                if (v != null && !v.isEmpty()) return col;
            }
            return null;
        }
        if (otherSubs == null || otherSubs.isEmpty()) return null;
        String hit = null;
        for (Map.Entry<String, Object> e : row.entrySet()) {
            String v = Json.text(e.getValue());
            if (v == null) continue;
            if (ownerSub != null && v.equalsIgnoreCase(ownerSub)) return null;
            if (hit == null) {
                for (String other : otherSubs) {
                    if (other != null && other.equalsIgnoreCase(v)) { hit = e.getKey(); break; }
                }
            }
        }
        return hit;
    }

    private static boolean ownedBy(Map<String, Object> row, Set<String> ownerCols, String ownerSub) {
        if (ownerCols.isEmpty()) return false;
        for (String col : ownerCols) {
            if (!ownerSub.equalsIgnoreCase(Json.text(row.get(col)))) return false;
        }
        return true;
    }

    // ---- wording -----------------------------------------------------------

    private static String count(int n, String noun) {
        return n + " " + noun + (n == 1 ? "" : "s");
    }

    private static String listed(Collection<String> names) {
        List<String> out = new ArrayList<>();
        for (String n : names) {
            if (out.size() == MAX_LISTED) break;
            out.add(n);
        }
        String s = String.join(", ", out);
        return names.size() > MAX_LISTED ? s + " and " + (names.size() - MAX_LISTED) + " more" : s;
    }
}
