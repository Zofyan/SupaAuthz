package nl.resync.supaauthz;

import java.util.ArrayList;
import java.util.List;

/**
 * Tiny, dependency-free JSON helpers. Not a full parser: just enough to read
 * top-level keys of an object (so nested "role" / "email" keys are not
 * confused with top-level claims) and to count the elements of an array.
 * Malformed input returns null / -1 instead of throwing.
 */
final class MiniJson {

    private MiniJson() {}

    /** Raw JSON text of the value of a top-level key in an object, or null. */
    static String topLevel(String json, String key) {
        if (json == null) return null;
        int start = skipWs(json, 0);
        if (start >= json.length() || json.charAt(start) != '{') return null;
        int i = start + 1;
        int n = json.length();
        while (i < n) {
            i = skipWs(json, i);
            if (i >= n || json.charAt(i) == '}') return null;
            if (json.charAt(i) == ',') { i++; continue; }
            if (json.charAt(i) != '"') return null;
            int kEnd = endOfString(json, i);
            if (kEnd < 0) return null;
            String k = unescape(json.substring(i + 1, kEnd));
            int colon = skipWs(json, kEnd + 1);
            if (colon >= n || json.charAt(colon) != ':') return null;
            int vs = skipWs(json, colon + 1);
            int ve = endOfValue(json, vs);
            if (ve < 0) return null;
            if (k.equals(key)) return json.substring(vs, ve);
            i = ve;
        }
        return null;
    }

    /**
     * Value at a dotted path such as "app_metadata.org_id" as text: a string
     * as-is, a number or boolean as written, an array of strings/numbers joined
     * with ", ". Null if missing, null, an object, or malformed.
     */
    static String pathText(String json, String dottedPath) {
        List<String> items = pathList(json, dottedPath);
        return items == null ? null : String.join(", ", items);
    }

    /**
     * Like pathText, but the elements stay apart: a string, number or boolean
     * gives one element, an array of them gives each element. Use this when a
     * value may itself contain a comma ("Acme, Inc"). Null if missing, null,
     * an object, malformed, or an array without usable elements.
     */
    static List<String> pathList(String json, String dottedPath) {
        if (json == null || dottedPath == null || dottedPath.isBlank()) return null;
        String cur = json;
        for (String key : dottedPath.trim().split("\\.")) {
            cur = topLevel(cur, key.trim());
            if (cur == null) return null;
        }
        String v = cur.trim();
        if (v.isEmpty() || v.equals("null") || v.startsWith("{")) return null;
        if (v.startsWith("\"")) {
            String s = asString(v);
            return s == null ? null : List.of(s);
        }
        if (v.startsWith("[")) {
            // Walk the elements properly: a string may contain a comma ("Acme, Inc").
            List<String> items = new java.util.ArrayList<>();
            int i = 1;
            int n = v.length();
            while (i < n) {
                i = skipWs(v, i);
                if (i >= n || v.charAt(i) == ']') break;
                if (v.charAt(i) == ',') { i++; continue; }
                int ve = endOfValue(v, i);
                if (ve < 0) break;
                String p = v.substring(i, ve).trim();
                i = ve;
                if (p.isEmpty() || p.equals("null") || p.startsWith("{") || p.startsWith("[")) continue;
                String sv = p.startsWith("\"") ? asString(p) : p;
                if (sv != null && !sv.isBlank()) items.add(sv);
            }
            return items.isEmpty() ? null : items;
        }
        return List.of(v);
    }

    /** String value of a top-level key, or null if missing / not a string. */
    static String topLevelString(String json, String key) {
        return asString(topLevel(json, key));
    }

    /** Unquotes a raw JSON string value; null if raw is not a string. */
    static String asString(String raw) {
        if (raw == null || raw.length() < 2 || raw.charAt(0) != '"') return null;
        return unescape(raw.substring(1, raw.length() - 1));
    }

    /** String elements of a raw JSON array (non-strings are skipped); null if not an array. */
    static List<String> asStringArray(String raw) {
        if (raw == null) return null;
        raw = raw.trim();
        if (!raw.startsWith("[")) return null;
        List<String> out = new ArrayList<>();
        int i = 1;
        int n = raw.length();
        while (i < n) {
            i = skipWs(raw, i);
            if (i >= n || raw.charAt(i) == ']') break;
            if (raw.charAt(i) == ',') { i++; continue; }
            int ve = endOfValue(raw, i);
            if (ve < 0) return out;
            String s = asString(raw.substring(i, ve));
            if (s != null) out.add(s);
            i = ve;
        }
        return out;
    }

    /** Number of elements if the body is a JSON array, otherwise -1. */
    static int arrayLength(String body) {
        if (body == null) return -1;
        String b = body.trim();
        if (!b.startsWith("[")) return -1;
        int i = 1;
        int n = b.length();
        int count = 0;
        while (i < n) {
            i = skipWs(b, i);
            if (i >= n) return -1;
            char c = b.charAt(i);
            if (c == ']') return count;
            if (c == ',') { i++; continue; }
            int ve = endOfValue(b, i);
            if (ve < 0) return -1;
            count++;
            i = ve;
        }
        return -1;
    }

    // ---- scanning -------------------------------------------------------

    private static int skipWs(String s, int i) {
        while (i < s.length() && Character.isWhitespace(s.charAt(i))) i++;
        return i;
    }

    /** Index of the closing quote of the string starting at i, or -1. */
    private static int endOfString(String s, int i) {
        for (int j = i + 1; j < s.length(); j++) {
            char c = s.charAt(j);
            if (c == '\\') j++;
            else if (c == '"') return j;
        }
        return -1;
    }

    /** Index just past the value starting at i, or -1. */
    private static int endOfValue(String s, int i) {
        if (i >= s.length()) return -1;
        char c = s.charAt(i);
        if (c == '"') {
            int e = endOfString(s, i);
            return e < 0 ? -1 : e + 1;
        }
        if (c == '{' || c == '[') {
            int depth = 0;
            for (int j = i; j < s.length(); j++) {
                char d = s.charAt(j);
                if (d == '"') {
                    j = endOfString(s, j);
                    if (j < 0) return -1;
                } else if (d == '{' || d == '[') {
                    depth++;
                } else if (d == '}' || d == ']') {
                    depth--;
                    if (depth == 0) return j + 1;
                }
            }
            return -1;
        }
        int j = i;
        while (j < s.length()) {
            char d = s.charAt(j);
            if (d == ',' || d == '}' || d == ']' || Character.isWhitespace(d)) break;
            j++;
        }
        return j == i ? -1 : j;
    }

    private static String unescape(String s) {
        if (s.indexOf('\\') < 0) return s;
        StringBuilder b = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c != '\\' || i + 1 >= s.length()) { b.append(c); continue; }
            char e = s.charAt(++i);
            switch (e) {
                case 'n': b.append('\n'); break;
                case 't': b.append('\t'); break;
                case 'r': b.append('\r'); break;
                case 'b': b.append('\b'); break;
                case 'f': b.append('\f'); break;
                case 'u':
                    if (i + 4 < s.length()) {
                        try {
                            b.append((char) Integer.parseInt(s.substring(i + 1, i + 5), 16));
                            i += 4;
                            break;
                        } catch (NumberFormatException ignored) {
                            // fall through to literal
                        }
                    }
                    b.append('u');
                    break;
                default: b.append(e); // \" \\ \/
            }
        }
        return b.toString();
    }
}
