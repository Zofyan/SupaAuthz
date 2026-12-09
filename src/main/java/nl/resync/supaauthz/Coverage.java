package nl.resync.supaauthz;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.function.Function;

/**
 * Coverage matrix: findings grouped per resource (table, RPC, bucket) or per
 * endpoint pattern, against every identity plus anon, with the worst verdict
 * per cell. Plus the gaps: where something was seen but not tested by some
 * identity, and what to do about it.
 *
 * Two directions matter and are kept apart:
 *   - "browsed as X": X sent requests to the resource, so X's rows were used as
 *     a baseline that the others were replayed against. Only clicking around as
 *     X fixes this.
 *   - "replayed as X": other identities' requests were sent again with X's
 *     token. SupaAuthz can fill this gap itself for reads (GET/HEAD).
 *
 * Pure computation over findings and traffic observations; no Swing.
 */
public final class Coverage {

    /** Column key for anonymous replays. */
    public static final String ANON = "\u0000anon";

    public enum GroupBy { RESOURCE, PATTERN }

    public enum GapKind {
        NOT_TESTED("Seen, never tested"),
        NOT_BROWSED("Not browsed as"),
        NOT_REPLAYED("Never replayed as"),
        INCONCLUSIVE("Only SKIPPED/ERROR as");

        public final String text;
        GapKind(String text) { this.text = text; }
        @Override public String toString() { return text; }
    }

    /** Worst first. EXPECTED/INFO rank above SECURE: a leak happened, the rules allow it. */
    public static int rank(Verdict v) {
        if (v == null) return -1;
        switch (v) {
            case CRITICAL: return 7;
            case VULNERABLE: return 6;
            case REVIEW: return 5;
            case ERROR: return 4;
            case SKIPPED: return 3;
            case EXPECTED: return 2;
            case INFO: return 1;
            case SECURE: return 0;
            default: return -1;
        }
    }

    static boolean inconclusive(Verdict v) {
        return v == Verdict.SKIPPED || v == Verdict.ERROR;
    }

    public static final class Column {
        public final String key;      // identity sub or ANON
        public final String label;
        public final boolean active;  // inactive identities are shown but produce no gaps
        public final String role;     // effective role, or null

        Column(String key, String label, boolean active, String role) {
            this.key = key;
            this.label = label;
            this.active = active;
            this.role = role;
        }
    }

    public static final class Cell implements Comparable<Cell> {
        public final EnumMap<Verdict, Integer> counts = new EnumMap<>(Verdict.class);
        public Verdict worst;
        public int total;
        /** This identity sent requests to the row's resource (it was an owner / baseline). */
        public boolean browsed;

        void add(Verdict v) {
            counts.merge(v, 1, Integer::sum);
            total++;
            if (rank(v) > rank(worst)) worst = v;
        }

        public boolean allInconclusive() {
            if (total == 0) return false;
            for (Verdict v : counts.keySet()) if (!inconclusive(v)) return false;
            return true;
        }

        /** "VULNERABLE (2 of 7)", "SECURE (5)", "browsed only", "untested". */
        public String text() {
            if (total == 0) return browsed ? "browsed only" : "untested";
            int w = counts.getOrDefault(worst, 0);
            return worst + (w == total ? " (" + total + ")" : " (" + w + " of " + total + ")");
        }

        /** "SECURE 5, REVIEW 1, VULNERABLE 1", worst last. */
        public String breakdown() {
            if (total == 0) return browsed ? "Not replayed as this identity; it only sent requests here itself."
                                           : "Not replayed as this identity, and it never sent requests here.";
            List<Verdict> vs = new ArrayList<>(counts.keySet());
            vs.sort(Comparator.comparingInt(Coverage::rank));
            List<String> parts = new ArrayList<>();
            for (Verdict v : vs) parts.add(v + " " + counts.get(v));
            return String.join(", ", parts) + (browsed ? "; also browsed as this identity." : "; never browsed as this identity.");
        }

        @Override public int compareTo(Cell o) {
            int c = Integer.compare(rank(worst), rank(o.worst));
            return c != 0 ? c : Integer.compare(total, o.total);
        }

        @Override public String toString() { return text(); }
    }

    public static final class Row {
        public final String key;
        public final String resource;
        public final String pattern;                          // null when grouped by resource
        public final TreeSet<String> methods = new TreeSet<>();
        public final TreeSet<String> patterns = new TreeSet<>();
        public final LinkedHashSet<String> browsedBy = new LinkedHashSet<>(); // subs, NO_SESSION, UNKNOWN_SESSION
        public final Map<String, Cell> cells = new HashMap<>();
        public final List<Finding> findings = new ArrayList<>();
        public final List<CoverageTracker.Obs> obs = new ArrayList<>();
        public Verdict worst;
        public int gaps;

        Row(String key, String resource, String pattern) {
            this.key = key;
            this.resource = resource;
            this.pattern = pattern;
        }

        public Cell cell(String columnKey) {
            return cells.computeIfAbsent(columnKey, k -> new Cell());
        }

        /** Patterns to name in "where to click", at most two. */
        String examplePatterns() {
            if (pattern != null) return pattern;
            List<String> p = new ArrayList<>(patterns);
            if (p.size() <= 2) return String.join("; ", p);
            return p.get(0) + "; " + p.get(1) + " (+" + (p.size() - 2) + " more)";
        }
    }

    public static final class Gap {
        public final GapKind kind;
        public final boolean high;
        public final Row row;
        public final String columnKey;     // null for NOT_TESTED
        public final String who;           // column label, or "—"
        public final String detail;
        public final String nextStep;
        /** Owner requests (GET/HEAD, with a baseline) that can be replayed to fill this gap. */
        public final List<Finding> replayable;

        Gap(GapKind kind, boolean high, Row row, String columnKey, String who,
            String detail, String nextStep, List<Finding> replayable) {
            this.kind = kind;
            this.high = high;
            this.row = row;
            this.columnKey = columnKey;
            this.who = who;
            this.detail = detail;
            this.nextStep = nextStep;
            this.replayable = replayable;
        }
    }

    public static final class Result {
        public final List<Column> columns = new ArrayList<>();
        public final List<Row> rows = new ArrayList<>();
        public final List<Gap> gaps = new ArrayList<>();
        public String anonNote;  // why anon has no gaps, or null

        public int coveredRows() {
            int n = 0;
            for (Row r : rows) if (r.gaps == 0) n++;
            return n;
        }
    }

    /** Replay candidates per gap are capped so one click never fires hundreds of requests. */
    static final int MAX_REPLAYS_PER_GAP = 25;

    /**
     * @param verdictFn     verdict as shown (public marks and org/role rules applied)
     * @param identities    all identities (inactive ones become columns without gaps)
     * @param anonOffReason null if anon replays are on and the anon key is known, else why not
     * @param isPublic      resources marked intended public: read-only rows on them get no per-identity gaps
     */
    public static Result compute(List<Finding> findings, Function<Finding, Verdict> verdictFn,
                                 List<CoverageTracker.Obs> observations, List<Identity> identities,
                                 String anonOffReason, GroupBy groupBy,
                                 java.util.function.Predicate<String> isPublic) {
        Result res = new Result();

        // Columns: anon, then identities in discovery order, then subs only known from findings.
        res.columns.add(new Column(ANON, anonOffReason == null ? "Anon" : "Anon (off)", anonOffReason == null, null));
        List<Identity> ids = new ArrayList<>(identities);
        ids.sort(Comparator.comparingLong(i -> i.discoveredAt));
        Map<String, Column> bySub = new LinkedHashMap<>();
        for (Identity i : ids) {
            Column c = new Column(i.sub, i.label + (i.active ? "" : " (inactive)"), i.active, i.effectiveRole());
            bySub.put(i.sub, c);
        }
        for (Finding f : findings) {
            String k = f.replaySub;
            if (k != null && !bySub.containsKey(k)) bySub.put(k, new Column(k, "removed " + shortSub(k), false, null));
        }
        res.columns.addAll(bySub.values());

        Map<String, Row> rows = new LinkedHashMap<>();
        for (Finding f : findings) {
            if (f.coverageResource == null) continue;
            Row r = row(rows, f.coverageResource, f.pattern, groupBy);
            r.findings.add(f);
            if (f.method != null) r.methods.add(f.method.toUpperCase(Locale.ROOT));
            if (f.pattern != null) r.patterns.add(f.pattern);
            if (f.ownerSub != null) r.browsedBy.add(f.ownerSub);
            // A tamper finding has no replay identity: no cell, but it counts for the row.
            Verdict v = verdictFn.apply(f);
            if (rank(v) > rank(r.worst)) r.worst = v;
            String col = f.replayKey();
            if (col == null) continue;
            r.cell(col).add(v);
        }
        for (CoverageTracker.Obs o : observations) {
            Row r = row(rows, o.resource, o.pattern, groupBy);
            r.obs.add(o);
            r.methods.add(o.method);
            r.patterns.add(o.pattern);
            r.browsedBy.add(o.sender);
        }
        for (Row r : rows.values()) {
            for (String b : r.browsedBy) if (bySub.containsKey(b)) r.cell(b).browsed = true;
        }

        res.rows.addAll(rows.values());
        res.rows.sort(Comparator.<Row>comparingInt(r -> -rank(r.worst))
                .thenComparing(r -> r.resource)
                .thenComparing(r -> r.pattern == null ? "" : r.pattern));

        if (anonOffReason != null) res.anonNote = "No anon gaps listed: " + anonOffReason + ".";
        for (Row r : res.rows) {
            // Browsing or replaying a public reference table as every identity proves nothing. Writes still count.
            boolean publicReadOnly = isPublic != null && isPublic.test(r.resource)
                    && (r.resource.startsWith("rpc:") || r.methods.stream().allMatch(m -> m.equals("GET") || m.equals("HEAD")));
            gaps(res, r, bySub, anonOffReason == null, publicReadOnly);
        }
        res.gaps.sort(Comparator.<Gap>comparingInt(g -> g.high ? 0 : 1)
                .thenComparingInt(g -> g.kind.ordinal())
                .thenComparing(g -> g.row.resource)
                .thenComparing(g -> g.row.pattern == null ? "" : g.row.pattern)
                .thenComparing(g -> g.who));
        return res;
    }

    private static Row row(Map<String, Row> rows, String resource, String pattern, GroupBy groupBy) {
        String p = groupBy == GroupBy.PATTERN ? (pattern == null ? "" : pattern) : null;
        String key = p == null ? resource : resource + "\u0001" + p;
        return rows.computeIfAbsent(key, k -> new Row(k, resource, p));
    }

    private static void gaps(Result res, Row r, Map<String, Column> bySub, boolean anonOn, boolean publicReadOnly) {
        if (r.findings.isEmpty()) {
            notTested(res, r, bySub);
            return;
        }
        if (publicReadOnly) return;
        Set<String> owners = new LinkedHashSet<>();
        boolean unknownOwner = false;
        for (Finding f : r.findings) {
            if (f.ownerSub != null) owners.add(f.ownerSub);
            else unknownOwner = true;
        }
        Set<String> browserRoles = new TreeSet<>(String.CASE_INSENSITIVE_ORDER);
        for (String b : r.browsedBy) {
            Column c = bySub.get(b);
            if (c != null && c.role != null) browserRoles.add(c.role);
        }

        for (Column c : bySub.values()) {
            if (!c.active) continue;
            Cell cell = r.cells.get(c.key);
            boolean browsed = r.browsedBy.contains(c.key);

            if (!browsed) {
                boolean peer = c.role != null && browserRoles.contains(c.role);
                add(res, r, new Gap(GapKind.NOT_BROWSED, peer, r, c.key, c.label,
                        "Browsed by " + labels(r.browsedBy, bySub)
                                + (peer ? "; a " + c.role + " did, " + c.label + " did not."
                                        : "; nobody with role " + (c.role == null ? "?" : c.role)
                                          + " did (may be expected for this role)."),
                        "Use the app as " + c.label + " where it loads " + r.examplePatterns(),
                        List.of()));
            }

            boolean othersOwn = unknownOwner || owners.stream().anyMatch(o -> !o.equals(c.key));
            if ((cell == null || cell.total == 0) && othersOwn) {
                List<Finding> cand = candidates(r, c.key);
                add(res, r, new Gap(GapKind.NOT_REPLAYED, true, r, c.key, c.label,
                        "Others' requests here were never sent with " + c.label
                                + "'s token (inactive, expired or discovered later).",
                        cand.isEmpty() ? "Writes/RPC only: right-click a request and test it across identities"
                                       : cand.size() + " read(s) can be replayed now: Replay reads for gaps",
                        cand));
            } else if (cell != null && cell.allInconclusive()) {
                List<Finding> cand = candidates(r, c.key);
                add(res, r, new Gap(GapKind.INCONCLUSIVE, true, r, c.key, c.label,
                        "Every replay as " + c.label + " was SKIPPED or ERROR: " + cell.breakdown(),
                        "Use the app as " + c.label + " to get a fresh token, then Replay reads for gaps",
                        cand));
            }
        }

        if (anonOn) {
            Cell cell = r.cells.get(ANON);
            if (cell == null || cell.total == 0) {
                List<Finding> cand = candidates(r, ANON);
                add(res, r, new Gap(GapKind.NOT_REPLAYED, true, r, ANON, "Anon",
                        "Never replayed without a session (anon test was off or the anon key arrived later).",
                        cand.isEmpty() ? "Writes/RPC only: right-click a request and test it across identities"
                                       : cand.size() + " read(s) can be replayed now: Replay reads for gaps",
                        cand));
            } else if (cell.allInconclusive()) {
                add(res, r, new Gap(GapKind.INCONCLUSIVE, true, r, ANON, "Anon",
                        "Every anon replay was ERROR: " + cell.breakdown(),
                        "Check the replay responses; Replay reads for gaps to retry",
                        candidates(r, ANON)));
            }
        }
    }

    /** Seen in traffic but no finding at all: say why, from the engine's not-tested reasons. */
    private static void notTested(Result res, Row r, Map<String, Column> bySub) {
        Map<String, Integer> reasons = new TreeMap<>();
        Map<String, Set<String>> reasonWho = new HashMap<>();
        int submitted = 0;
        for (CoverageTracker.Obs o : r.obs) {
            submitted += o.submitted;
            for (Map.Entry<String, Integer> e : o.notTested.entrySet()) {
                reasons.merge(e.getKey(), e.getValue(), Integer::sum);
                reasonWho.computeIfAbsent(e.getKey(), k -> new LinkedHashSet<>()).add(label(o.sender, bySub));
            }
        }
        List<String> parts = new ArrayList<>();
        for (Map.Entry<String, Integer> e : reasons.entrySet()) {
            parts.add(e.getKey() + " ×" + e.getValue() + " (" + String.join(", ", reasonWho.get(e.getKey())) + ")");
        }
        if (submitted > 0) parts.add(submitted + " submitted, results pending or cleared");

        String step;
        boolean high = true;
        if (reasons.containsKey(CoverageTracker.R_FUNCTION)) {
            step = "Edge function (often runs as service_role, so its own checks are all there is): "
                    + "right-click the request: SupaAuthz: test this request across identities";
        } else if (reasons.containsKey(CoverageTracker.R_WRITE)) {
            step = "Right-click the request: SupaAuthz: test this request across identities";
        } else if (reasons.containsKey(CoverageTracker.R_LARGE_BODY)) {
            step = "Large body (upload): right-click the request: SupaAuthz: test this request across identities";
        } else if (reasons.containsKey(CoverageTracker.R_RPC)) {
            step = "Right-click the call, or enable Auto-test RPC calls if the function is read-only";
        } else if (reasons.containsKey(CoverageTracker.R_AUTOTEST_OFF)) {
            step = "Turn Auto-test on and load it again";
        } else if (reasons.keySet().stream().anyMatch(k -> k.startsWith("owner got"))) {
            step = "The sender itself got no 2xx: load it as a user who may see it";
        } else if (reasons.containsKey(CoverageTracker.R_NO_SESSION)) {
            step = "Only loaded without login: probably public; check, then mark intended public";
            high = false;
        } else if (reasons.containsKey(CoverageTracker.R_UNKNOWN_SESSION)) {
            step = "Bearer not tied to a known user (cookie/SSR or other token): test by hand";
            high = false;
        } else {
            step = "Load it again";
        }
        add(res, r, new Gap(GapKind.NOT_TESTED, high, r, null, "—",
                parts.isEmpty() ? "No requests recorded." : String.join("; ", parts), step, List.of()));
    }

    private static void add(Result res, Row r, Gap g) {
        res.gaps.add(g);
        r.gaps++;
    }

    /**
     * Latest GET/HEAD owner request per (pattern, owner) in this row that was
     * not sent by the target itself, capped. Only reads are ever replayed to
     * fill a gap: writes and RPC calls change data.
     */
    static List<Finding> candidates(Row r, String target) {
        Map<String, Finding> latest = new LinkedHashMap<>();
        for (Finding f : r.findings) {
            if (!f.safeMethod || f.ownerRR == null) continue;
            if (!ANON.equals(target) && target.equals(f.ownerSub)) continue;
            latest.put(f.pattern + "\u0001" + f.ownerSub, f);
        }
        List<Finding> out = new ArrayList<>(latest.values());
        return out.size() > MAX_REPLAYS_PER_GAP ? out.subList(out.size() - MAX_REPLAYS_PER_GAP, out.size()) : out;
    }

    /** Display name of a browsedBy entry. */
    static String label(String key, Map<String, Column> bySub) {
        if (CoverageTracker.NO_SESSION.equals(key)) return "no session";
        if (CoverageTracker.UNKNOWN_SESSION.equals(key)) return "unknown session";
        Column c = bySub.get(key);
        return c != null ? c.label : "removed " + shortSub(key);
    }

    static String labels(Set<String> keys, Map<String, Column> bySub) {
        if (keys.isEmpty()) return "nobody";
        List<String> out = new ArrayList<>();
        for (String k : keys) out.add(label(k, bySub));
        return String.join(", ", out);
    }

    private static String shortSub(String sub) {
        return sub.length() > 8 ? sub.substring(0, 8) : sub;
    }
}
