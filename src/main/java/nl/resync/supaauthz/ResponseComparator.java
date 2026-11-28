package nl.resync.supaauthz;

import burp.api.montoya.http.message.responses.HttpResponse;

import java.util.Arrays;
import java.util.Locale;

/**
 * Supabase-aware comparison of a replayed response against the owner's.
 *
 * Rules:
 *   - Only a 2xx replay can be a leak.
 *   - A 4xx replay is SECURE only when it is a denial: 401, 403, 404, 406
 *     (unless the body is an HTML block page: ERROR), or a 400 that says so
 *     (storage "not found", Postgres 42501 / RLS, an RPC exception worded as a
 *     refusal). 429, 408 and other 4xx say nothing about access control and
 *     are ERROR; 409/416/422 and an unexplained 400 are REVIEW. A rate limit
 *     must never be read as "RLS blocked it".
 *   - A rejected token or API key => ERROR.
 *   - 5xx replay  => ERROR  (the replay broke; says nothing about authz).
 *   - 1xx/3xx     => REVIEW (not a leak by itself, but worth a look).
 *   - Storage object content is compared byte for byte; everything else is
 *     treated as JSON (whitespace-insensitive), because PostgREST returns
 *     200 + "[]" when RLS filters every row, so status codes alone lie.
 *   - HEAD on PostgREST has no body: the answer to a count query is the total
 *     in Content-Range, so that is what is compared.
 *   - Row sets (a JSON array of objects) are compared row by row, see rowVerdict:
 *     one of the owner's rows in the replay is a leak, also when the replay
 *     holds other rows too. Two corrections on top of that: rows that carry
 *     the replayer's own user id are REVIEW (shared with it, probably on
 *     purpose), and "no row matched by id" is not SECURE when a row matches
 *     once the id is left out.
 */
public final class ResponseComparator {

    /**
     * @param storageObject  true for storage object content (byte compare)
     * @param safeMethod     true for reads (GET/HEAD, storage list). A 2xx empty
     *                       body on a write or RPC is ambiguous (204 is returned
     *                       whether 0 or N rows were touched), so it becomes
     *                       REVIEW instead of SECURE.
     * @param head           true for HEAD: no body, compare Content-Range totals
     */
    public Verdict compare(HttpResponse owner, HttpResponse replay, boolean anonymous,
                           boolean storageObject, boolean safeMethod, boolean head) {
        return compare(owner, replay, anonymous, storageObject, safeMethod, head, true);
    }

    /**
     * @param exactCount for HEAD: the request asked for Prefer: count=exact. A
     *                   planned or estimated count comes from the query planner,
     *                   which does not apply RLS, so it proves nothing either way.
     */
    public Verdict compare(HttpResponse owner, HttpResponse replay, boolean anonymous,
                           boolean storageObject, boolean safeMethod, boolean head, boolean exactCount) {
        return judge(owner, replay, anonymous, storageObject, safeMethod, head, exactCount, Integer.MAX_VALUE).verdict;
    }

    /** Rows per response that Supabase's API returns at most by default (PostgREST max-rows). */
    static final int SERVER_MAX_ROWS = 1000;

    /** A verdict plus, when both bodies were row sets, how the rows compared. */
    public static final class Outcome {
        public final Verdict verdict;
        /** Null when the bodies were not compared row by row. */
        final RowComparison rows;
        /** The replay filled its page, so rows it may see can lie beyond it. */
        final boolean truncated;
        /** Set when the rows both got each carry the replayer's user id: the column that does. */
        final String sharedVia;
        /** No row matched by id, but a replay row equals an owner row once the id is left out. */
        final boolean sameContentOtherId;

        Outcome(Verdict verdict, RowComparison rows, boolean truncated) {
            this(verdict, rows, truncated, null, false);
        }

        Outcome(Verdict verdict, RowComparison rows, boolean truncated, String sharedVia, boolean sameContentOtherId) {
            this.verdict = verdict;
            this.rows = rows;
            this.truncated = truncated;
            this.sharedVia = sharedVia;
            this.sameContentOtherId = sameContentOtherId;
        }
    }

    /**
     * Like compare, and also returns the row comparison behind the verdict.
     *
     * @param pageLimit rows the request asked for at most (limit or Range), Integer.MAX_VALUE
     *                  when it asked for everything, 0 when it started at an offset. Decides
     *                  whether "none of the owner's rows came back" covers everything the
     *                  replayer can see. See SupabaseDetector.pageLimit.
     */
    public Outcome judge(HttpResponse owner, HttpResponse replay, boolean anonymous,
                         boolean storageObject, boolean safeMethod, boolean head, boolean exactCount,
                         int pageLimit) {
        return judge(owner, replay, anonymous, storageObject, safeMethod, head, exactCount, pageLimit, null);
    }

    /**
     * @param replaySub user id of the replay identity, or null. Rows that carry it
     *                  (a message to the replayer, a membership) are plausibly shared
     *                  with it on purpose, so they are REVIEW instead of a leak.
     */
    public Outcome judge(HttpResponse owner, HttpResponse replay, boolean anonymous,
                         boolean storageObject, boolean safeMethod, boolean head, boolean exactCount,
                         int pageLimit, String replaySub) {
        Outcome[] out = new Outcome[1];
        Verdict v = decide(owner, replay, anonymous, storageObject, safeMethod, head, exactCount, pageLimit,
                anonymous ? null : replaySub, out);
        return out[0] != null ? out[0] : new Outcome(v, null, false);
    }

    private Verdict decide(HttpResponse owner, HttpResponse replay, boolean anonymous,
                           boolean storageObject, boolean safeMethod, boolean head, boolean exactCount,
                           int pageLimit, String replaySub, Outcome[] detail) {
        if (replay == null) return Verdict.ERROR;
        // A rejected token or API key says nothing about RLS. Without this, an
        // expired token's 401 would be counted as SECURE: a false negative.
        if (tokenRejection(replay, storageObject) != null) return Verdict.ERROR;
        if (apiKeyRejection(replay) != null) return Verdict.ERROR;

        int sc = replay.statusCode();
        if (sc >= 500) return Verdict.ERROR;
        if (sc >= 400) return clientError(sc, replay.bodyToString());
        if (sc < 200 || sc >= 300) return Verdict.REVIEW;

        // From here on the replay is 2xx.
        boolean ownerOk = owner != null && owner.statusCode() >= 200 && owner.statusCode() < 300;
        Verdict leak = anonymous ? Verdict.CRITICAL : Verdict.VULNERABLE;

        if (storageObject) {
            byte[] r = replay.body().getBytes();
            // 2xx on someone else's object with nothing to compare (e.g. HEAD):
            // access looks granted, a human has to confirm.
            if (r.length == 0) return Verdict.REVIEW;
            if (ownerOk && Arrays.equals(r, owner.body().getBytes())) return leak;
            return Verdict.REVIEW;
        }

        String replayBody = replay.bodyToString().trim();

        if (head && replayBody.isEmpty()) {
            return exactCount ? compareCounts(owner, replay, anonymous, ownerOk) : Verdict.REVIEW;
        }

        // RLS filtered everything out (the Supabase-specific gotcha).
        if (isEmpty(replayBody)) return safeMethod ? Verdict.SECURE : Verdict.REVIEW;

        String ownerBody = owner == null ? "" : owner.bodyToString().trim();

        // Byte-identical (modulo whitespace) non-empty data => the other principal
        // saw what the owner sees. Strongest signal of broken access control.
        if (ownerOk && !isEmpty(ownerBody) && normalize(replayBody).equals(normalize(ownerBody))) {
            String via = replaySub == null ? null : namedIn(RowComparison.rows(ownerBody), replaySub);
            if (via == null) return leak;
            detail[0] = new Outcome(Verdict.REVIEW, null, false, via, false);
            return Verdict.REVIEW;
        }

        // Different bodies. If both are rows, look at which rows came back.
        RowComparison rows = ownerOk ? RowComparison.of(ownerBody, replayBody) : null;
        if (rows != null && !rows.baseline.isEmpty()) {
            long total = contentRangeTotal(replay);
            boolean truncated = rows.other.size() >= Math.min(pageLimit, SERVER_MAX_ROWS) || total > rows.other.size();
            Verdict v = rowVerdict(rows, anonymous, safeMethod, truncated, leak);
            String via = null;
            boolean sameContent = false;
            if (PublicResources.isLeak(v) && replaySub != null) {
                via = namedIn(sharedRows(rows), replaySub);
                if (via != null) v = Verdict.REVIEW;
            } else if (v == Verdict.SECURE && sameContentOtherId(rows)) {
                // The id did not identify the content (an alias, a view, a generated id).
                sameContent = true;
                v = Verdict.REVIEW;
            }
            detail[0] = new Outcome(v, rows, truncated, via, sameContent);
            return v;
        }

        // Non-empty, non-identical 2xx content that is not a row set. Could be the
        // replayer's own data (fine) or a partial leak (not fine). Only a human can tell.
        return Verdict.REVIEW;
    }

    /**
     * Verdict for two different, non-empty row sets.
     *   - An owner row came back unchanged            => leak, however many other
     *     rows surround it. This is the partial leak body equality cannot see.
     *   - Same id, other content                      => REVIEW: the row is visible
     *     in some form (other columns, a volatile value, embedded rows filtered),
     *     or the id is not a row id at all (an RPC keyed by category).
     *   - None of the owner's rows, matched by id, on a read by a user, and the
     *     replay did not fill its page              => SECURE: the replayer got
     *     everything it may see and the owner's rows are not in it.
     *   - None of the owner's rows otherwise          => REVIEW. Without an id,
     *     one volatile column makes equal rows look different; with a full page
     *     the owner's rows may be further down; anon has no rows of its own, so
     *     whatever it reads deserves a look; on a write the rows are what the
     *     replayer changed.
     */
    /** The owner's rows that came back unchanged. */
    private static java.util.List<java.util.Map<String, Object>> sharedRows(RowComparison rows) {
        java.util.Set<String> got = new java.util.HashSet<>();
        for (java.util.Map<String, Object> r : rows.other) got.add(Json.canonical(r));
        java.util.List<java.util.Map<String, Object>> out = new java.util.ArrayList<>();
        for (java.util.Map<String, Object> r : rows.baseline) if (got.contains(Json.canonical(r))) out.add(r);
        return out;
    }

    /**
     * The first column through which every one of these rows carries the user
     * id, or null if a row does not carry it (or there are no rows).
     */
    static String namedIn(java.util.List<java.util.Map<String, Object>> rows, String sub) {
        if (rows == null || rows.isEmpty() || sub == null || sub.isEmpty()) return null;
        String via = null;
        for (java.util.Map<String, Object> row : rows) {
            String col = null;
            for (java.util.Map.Entry<String, Object> e : row.entrySet()) {
                if (sub.equalsIgnoreCase(Json.text(e.getValue()))) { col = e.getKey(); break; }
            }
            if (col == null) return null;
            if (via == null) via = col;
        }
        return via;
    }

    /** True if a replay row equals an owner row in everything but the key column. */
    private static boolean sameContentOtherId(RowComparison rows) {
        if (!rows.keyed()) return false;
        java.util.Set<String> owned = new java.util.HashSet<>();
        for (java.util.Map<String, Object> r : rows.baseline) {
            String c = withoutKey(r, rows.keyColumn);
            if (c != null) owned.add(c);
        }
        for (java.util.Map<String, Object> r : rows.other) {
            String c = withoutKey(r, rows.keyColumn);
            if (c != null && owned.contains(c)) return true;
        }
        return false;
    }

    private static String withoutKey(java.util.Map<String, Object> row, String key) {
        java.util.Map<String, Object> copy = new java.util.LinkedHashMap<>(row);
        copy.remove(key);
        return copy.isEmpty() ? null : Json.canonical(copy);
    }

    static Verdict rowVerdict(RowComparison rows, boolean anonymous, boolean safeMethod,
                              boolean truncated, Verdict leak) {
        if (rows.sharedExact > 0) return leak;
        if (rows.sharedByKey > 0) return Verdict.REVIEW;
        if (rows.keyed() && safeMethod && !anonymous && !truncated) return Verdict.SECURE;
        return Verdict.REVIEW;
    }

    /**
     * HEAD on PostgREST (supabase-js select('*', {count:'exact', head:true})):
     * the body is always empty and the result is the total in Content-Range.
     *   - total 0                      => SECURE (RLS left no rows)
     *   - no total to read             => REVIEW (nothing to compare)
     *   - anon, same non-zero total    => leak: anon has no rows of its own
     *   - a user, any non-zero total   => REVIEW: an equal count may be the
     *     replayer's own rows, a count cannot tell whose rows were counted
     */
    private static Verdict compareCounts(HttpResponse owner, HttpResponse replay, boolean anonymous, boolean ownerOk) {
        long total = contentRangeTotal(replay);
        if (total == 0) return Verdict.SECURE;
        if (total < 0) return Verdict.REVIEW;
        if (anonymous && ownerOk && total == contentRangeTotal(owner)) return Verdict.CRITICAL;
        return Verdict.REVIEW;
    }

    /** The total after the slash in Content-Range ("0-24/573" gives 573); -1 if absent or unknown ("0-24/*"). */
    static long contentRangeTotal(HttpResponse r) {
        if (r == null) return -1;
        String v;
        try {
            v = r.headerValue("Content-Range");
        } catch (RuntimeException e) {
            return -1;
        }
        if (v == null) return -1;
        int slash = v.lastIndexOf('/');
        if (slash < 0) return -1;
        try {
            return Long.parseLong(v.substring(slash + 1).trim());
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    /**
     * What a 4xx replay means. Only an actual denial is SECURE; a status that
     * can have another cause must not hide a leak behind a green row.
     */
    static Verdict clientError(int sc, String body) {
        switch (sc) {
            case 401: // PostgREST: anon lacks the privilege
            case 403: // PostgREST 42501 for a logged-in user; storage "Unauthorized"
            case 404: // unknown / hidden resource
            case 406: // PGRST116: a single object was asked for and no row was visible
                // Supabase answers these in JSON. An HTML page is a WAF or CDN block in
                // front of it: the request never reached the access check.
                return looksLikeHtml(body) ? Verdict.ERROR : Verdict.SECURE;
            case 400:
                return denialBody(body) ? Verdict.SECURE : Verdict.REVIEW;
            case 409: // conflict: the write got as far as a constraint
            case 416: // requested range beyond the rows this identity sees
            case 422:
                return Verdict.REVIEW;
            default:  // 429 rate limit, 408, 405, 413, ...: nothing to conclude
                return Verdict.ERROR;
        }
    }

    static boolean looksLikeHtml(String body) {
        if (body == null) return false;
        String b = head(body).trim();
        return b.startsWith("<!doctype") || b.startsWith("<html") || b.startsWith("<head") || b.startsWith("<body");
    }

    /** Markers (lower case) of a 400 that is really a denial. */
    private static final String[] DENIAL_MARKERS = {
            "not_found", "object not found", "bucket not found",   // storage-api: denied or missing object
            "\"statuscode\":\"403\"", "\"statuscode\":\"404\"",
            "unauthorized", "row-level security", "permission denied",
            "\"42501\"",                                            // insufficient_privilege
    };

    /**
     * Words that make an RPC's own exception (RAISE EXCEPTION, code P0001) a
     * refusal. Any other P0001 ("insufficient funds", "invoice already paid")
     * is a business rule that may fire before, or instead of, an ownership
     * check, so it is not counted as a denial.
     */
    private static final String[] REFUSAL_WORDS = {
            "denied", "notallowed", "notpermitted", "unauthori", "notauthori", "forbidden",
            "permission", "notfound", "access", "notyour", "notowner", "nottheowner",
    };

    private static boolean denialBody(String body) {
        if (body == null || body.isEmpty()) return false;
        // Compared without spaces, so "statusCode": "403" and "statusCode":"403" both match.
        String b = head(body).replace(" ", "");
        for (String m : DENIAL_MARKERS) {
            if (b.contains(m.replace(" ", ""))) return true;
        }
        if (b.contains("\"p0001\"")) {
            for (String w : REFUSAL_WORDS) if (b.contains(w)) return true;
        }
        return false;
    }

    /** Body markers of a JWT that was rejected for being expired or invalid (lower case). */
    private static final String[][] JWT_REJECTION_MARKERS = {
            {"jwt expired", "JWT expired"},
            {"token is expired", "token is expired"},
            {"claim timestamp check failed", "\"exp\" claim timestamp check failed"},
            {"pgrst303", "PGRST303 (JWT claims validation failed)"},
            {"pgrst301", "PGRST301 (JWT could not be decoded or is invalid)"},
            {"invalidjwt", "InvalidJWT"},
            {"invalid jwt", "invalid JWT"},
            {"jwt malformed", "JWT malformed"},
            {"jwserror", "JWSError"},
    };

    /**
     * Returns a short reason if the response shows the bearer token itself was
     * rejected (expired or invalid), else null. Applies to a 401 from anything,
     * and to a 400/403 from storage (storage-api reports bad JWTs with those).
     * PGRST302 (anonymous requests disabled) is deliberately not matched: that
     * is a real denial.
     */
    public static String tokenRejection(HttpResponse r, boolean storageObject) {
        if (r == null) return null;
        int sc = r.statusCode();
        boolean candidate = sc == 401 || (storageObject && (sc == 400 || sc == 403));
        if (!candidate) return null;
        String body = r.bodyToString();
        if (body == null || body.isEmpty()) return null;
        String b = head(body);
        for (String[] m : JWT_REJECTION_MARKERS) {
            if (b.contains(m[0])) return sc + ": " + m[1];
        }
        return null;
    }

    /**
     * Returns a short reason if the gateway refused the project API key (the
     * apikey header), else null. That is a problem with the key SupaAuthz sent,
     * for instance the anon key of another project, and not a denial by RLS.
     */
    public static String apiKeyRejection(HttpResponse r) {
        if (r == null) return null;
        int sc = r.statusCode();
        if (sc != 401 && sc != 403) return null;
        String body = r.bodyToString();
        if (body == null || body.isEmpty()) return null;
        String b = head(body);
        if (b.contains("invalid api key")) return sc + ": Invalid API key";
        if (b.contains("no api key found")) return sc + ": No API key found in request";
        return null;
    }

    private static String head(String body) {
        return (body.length() > 4096 ? body.substring(0, 4096) : body).toLowerCase(Locale.ROOT);
    }

    static boolean isEmpty(String b) {
        return b.isEmpty() || b.equals("[]") || b.equals("{}")
                || b.equals("null") || b.equals("[ ]") || b.equals("{ }");
    }

    /** Whitespace-insensitive compare. NOTE: volatile fields (timestamps, etc.)
     *  can make genuinely-identical rows look different and vice versa; this is
     *  the main false-positive/negative source. Triage REVIEW rows by eye. */
    private static String normalize(String s) {
        return s.replaceAll("\\s+", "");
    }
}
