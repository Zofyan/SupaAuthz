package nl.resync.supaauthz;

import burp.api.montoya.http.message.responses.HttpResponse;

/**
 * Builds the human-readable parts of a finding: which two principals were
 * compared and a one-sentence explanation of what happened.
 */
final class Explainer {

    private static final int MAX_ENDPOINT = 120;

    private Explainer() {}

    /** Short "who vs who" label for the Roles column. */
    static String roles(Identity owner, Identity replay, boolean anon) {
        String o = owner == null ? "unknown" : owner.label + " [" + owner.effectiveRole() + "]";
        String r = anon ? "ANON" : replay == null ? "unknown" : replay.label + " [" + replay.effectiveRole() + "]";
        return o + " → " + r;
    }

    /** Comparison type: Anon / Same role / Cross-role (a → b). */
    static String comparison(Identity owner, Identity replay, boolean anon) {
        if (anon) return "Anon";
        if (owner == null || replay == null) return "Unknown owner";
        String a = owner.effectiveRole();
        String b = replay.effectiveRole();
        if (a.equalsIgnoreCase(b)) return "Same role (" + a + ")";
        return "Cross-role (" + a + " → " + b + ")";
    }

    /**
     * One sentence: what was sent as whom, and what the replay got.
     *
     * @param tokenRejection non-null when the replay's token was rejected (e.g. "401: JWT expired")
     * @param rejectionNote  why a refresh-and-retry did not help, may be null
     */
    static String explain(String method, String endpoint, Identity owner, Identity replay, boolean anon,
                          HttpResponse ownerResp, HttpResponse replayResp,
                          Verdict v, boolean storageObject, boolean safeMethod,
                          String tokenRejection, String rejectionNote) {
        return explain(method, endpoint, owner, replay, anon, ownerResp, replayResp, v, storageObject, safeMethod,
                tokenRejection, rejectionNote, null);
    }

    /** @param detail the row comparison behind the verdict, may be null */
    static String explain(String method, String endpoint, Identity owner, Identity replay, boolean anon,
                          HttpResponse ownerResp, HttpResponse replayResp,
                          Verdict v, boolean storageObject, boolean safeMethod,
                          String tokenRejection, String rejectionNote, ResponseComparator.Outcome detail) {
        String ownerWho = owner != null ? owner.who() : "an unrecognised session";
        String replayWho = anon ? "anonymous (anon key only, no user session)"
                : replay != null ? replay.who() : "an unknown identity";

        String start = "Original " + method + " " + shorten(endpoint)
                + " was sent as " + ownerWho + " and got " + describe(ownerResp, storageObject)
                + "; replayed as " + replayWho + ", ";
        if (tokenRejection != null) {
            if (anon) {
                return start + "the anon key was rejected (" + tokenRejection
                        + "), so this says nothing about access control. Load the app without logging in so the "
                        + "current anon key is seen, then retest.";
            }
            return start + "the token was rejected (" + tokenRejection + ")"
                    + (rejectionNote != null ? "; " + rejectionNote : "")
                    + ", so this says nothing about access control. Check the local clock, or use the app as "
                    + (replay != null ? replay.label : "that identity") + " to get a fresh token and retest.";
        }
        if (detail != null && detail.sharedVia != null) {
            return start + "it got " + (detail.rows == null ? "the same rows" : detail.rows.sharedExact + " of the owner's "
                    + detail.rows.baseline.size() + " rows unchanged") + ", but each of them carries its own user id ("
                    + detail.sharedVia + "), so they look shared with it. Check that it is meant to see them.";
        }
        if (detail != null && detail.rows != null) {
            String byRows = rowOutcome(v, detail, anon, safeMethod);
            if (byRows != null) return start + byRows;
        }
        return start + outcome(v, ownerResp, replayResp, storageObject, safeMethod);
    }

    /** What a row by row comparison showed, or null to fall back to the general wording. */
    static String rowOutcome(Verdict v, ResponseComparator.Outcome detail, boolean anon, boolean safeMethod) {
        RowComparison rc = detail.rows;
        int owned = rc.baseline.size();
        int got = rc.other.size();
        String ofOwner = "of the owner's " + owned + (owned == 1 ? " row" : " rows");
        String among = got + (got == 1 ? " row" : " rows");
        switch (v) {
            case CRITICAL:
            case VULNERABLE: {
                String s = "it got " + rc.sharedExact + " " + ofOwner + " unchanged";
                if (rc.sharedByKey > 0) s += " and " + rc.sharedByKey + " more with the same id but other content";
                if (!rc.otherOnly.isEmpty()) s += ", among " + among + " in total";
                return s + (rc.sharedExact < owned || !rc.otherOnly.isEmpty()
                        ? ". The bodies differ, but those rows are the owner's." : ".");
            }
            case SECURE:
                return "it got " + among + " and none " + ofOwner + " (matched by " + rc.keyColumn
                        + "), and that is everything this query returns for it.";
            case REVIEW:
                if (detail.sameContentOtherId) {
                    return "it got " + among + " with other " + rc.keyColumn + " values, but at least one has the same content as "
                            + "a row of the owner's. The " + rc.keyColumn + " may not identify the row here; compare the two responses.";
                }
                if (rc.sharedByKey > 0) {
                    return "it got " + rc.sharedByKey + " " + ofOwner + " with the same " + rc.keyColumn
                            + " but other content. Either it sees those rows with other columns, values or embedded rows, "
                            + "or the id is not a row id here; compare the two responses.";
                }
                if (!safeMethod) {
                    return "it got " + among + " back, none " + ofOwner
                            + "; on a write these are the rows it changed, so check whose they are.";
                }
                if (anon) {
                    return "it got " + among + ", none " + ofOwner
                            + ". Anonymous has no rows of its own, so check whether these are meant to be public.";
                }
                if (!rc.keyed()) {
                    return "it got " + among + ", none identical to the owner's, but the rows have no id to match on, "
                            + "so one changing column would hide a match; check by hand.";
                }
                if (detail.truncated) {
                    return "it got " + among + ", none " + ofOwner + ", but that is a full page: "
                            + "the owner's rows may be further down, so nothing is proven.";
                }
                return null;
            default:
                return null;
        }
    }

    /** Explanation of a tampered replay: the same user, with the app's query loosened. */
    static String tampered(String method, String endpoint, Identity owner, HttpResponse ownerResp,
                           String change, String result) {
        return "Original " + method + " " + shorten(endpoint) + " was sent as "
                + (owner != null ? owner.who() : "an unrecognised session") + " and got " + describe(ownerResp, false)
                + "; sent again as the same user " + change + ", " + result;
    }

    /**
     * SKIPPED finding: the replay was not sent because the identity's token was
     * unusable. reason starts with "token expired at HH:mm" or "token was rejected at ...".
     */
    static String skipped(Identity replay, String reason) {
        return "Replay as " + replay.who() + " was skipped: " + reason + ". Use the app as " + replay.label
                + " to get a fresh token, then use Reset tested-cache or the right-click action to retest.";
    }

    private static String outcome(Verdict v, HttpResponse owner, HttpResponse r, boolean storage, boolean safeMethod) {
        if (r == null) return "the replay got no response.";
        int sc = r.statusCode();
        // HEAD count query: no body on either side, the totals are all there is.
        long count = !storage && r.body().length() == 0 ? ResponseComparator.contentRangeTotal(r) : -1;
        long ownerCount = ResponseComparator.contentRangeTotal(owner);
        switch (v) {
            case CRITICAL:
            case VULNERABLE:
                if (count > 0) return "it got the same row count (" + count + "), and it has no rows of its own.";
                return "it got the same " + (storage ? "file content" : "data")
                        + " (" + describe(r, storage) + ").";
            case SECURE:
                if (sc >= 400) return "it was denied with " + sc + ".";
                return "it got " + sc + " with no rows, so RLS filtered it.";
            case ERROR: {
                String key = ResponseComparator.apiKeyRejection(r);
                if (key != null) {
                    return "the project API key was rejected (" + key + "), so this says nothing about access control. "
                            + "Check that the request belongs to the project whose key was captured.";
                }
                if (sc == 429) return "it was rate limited (429), so nothing can be concluded. Retest it later.";
                if (sc >= 400 && sc < 500 && ResponseComparator.looksLikeHtml(r.bodyToString())) {
                    return "it got " + sc + " with an HTML page, which looks like a WAF or CDN block in front of Supabase "
                            + "and not an answer from the access check, so nothing can be concluded.";
                }
                return "the server returned " + sc + ", so nothing can be concluded.";
            }
            case REVIEW:
            default:
                if (sc == 400) return "it got 400 without a recognisable denial; check the error to see whether this identity was refused or the request just failed.";
                if (sc == 409) return "it got 409: the write was not refused by RLS but ran into a conflict; check by hand.";
                if (sc < 200 || sc >= 300) return "it got " + sc + "; check by hand.";
                if (count > 0) {
                    return "it got a row count of " + count + (ownerCount >= 0 ? " (owner: " + ownerCount + ")" : "")
                            + "; a count cannot show whose rows were counted, so check whether these are the replayer's own rows.";
                }
                if (storage && r.body().length() == 0) {
                    return "it got " + sc + " without a body, so access looks granted but could not be compared; check by hand.";
                }
                if (!storage && !safeMethod && isEmpty(r.bodyToString())) {
                    return "it got " + sc + " with an empty body, which PostgREST also returns when no rows were touched; check whether the change was applied.";
                }
                return "it got different " + (storage ? "content" : "data") + " (" + describe(r, storage)
                        + "); check whether this is the replayer's own data or a partial leak.";
        }
    }

    /** "200, 3 rows" / "200, 512 bytes" / "no response". */
    static String describe(HttpResponse r, boolean storage) {
        if (r == null) return "no response";
        int sc = r.statusCode();
        if (!storage) {
            int rows = MiniJson.arrayLength(r.bodyToString());
            if (rows >= 0) return sc + ", " + rows + (rows == 1 ? " row" : " rows");
            long total = r.body().length() == 0 ? ResponseComparator.contentRangeTotal(r) : -1;
            if (total >= 0) return sc + ", count " + total;
        }
        return sc + ", " + r.body().length() + " bytes";
    }

    private static boolean isEmpty(String b) {
        String t = b == null ? "" : b.trim();
        return t.isEmpty() || t.equals("[]") || t.equals("{}") || t.equals("null");
    }

    private static String shorten(String s) {
        if (s == null) return "";
        return s.length() <= MAX_ENDPOINT ? s : s.substring(0, MAX_ENDPOINT) + "…";
    }
}
