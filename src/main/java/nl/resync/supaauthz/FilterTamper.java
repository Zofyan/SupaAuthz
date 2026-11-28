package nl.resync.supaauthz;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * URL rewriting and query analysis for the "filters removed / select=*" check.
 * The check re-sends a user's own PostgREST table read without the app's
 * filters and with every column requested, to see whether Row Level Security
 * or only the client-side query limited what came back. Pure string work on
 * the request target (path plus query); never throws on odd input.
 */
final class FilterTamper {

    /** Most rows a tampered read may ask for. */
    static final int ROW_CAP = 100;

    private static final String TABLE_PREFIX = "/rest/v1/";

    private static final Set<String> NON_FILTER_KEYS =
            // apikey: supabase-js never sends it there, but the gateway accepts the key as a parameter.
            Set.of("select", "order", "limit", "offset", "columns", "on_conflict", "apikey");

    private static final String[] SENSITIVE_PARTS = {
            "password", "passwd", "pwd", "secret", "token", "api_key", "apikey", "private",
            "hash", "salt", "ssn", "bsn", "iban", "card", "cvv", "otp", "mfa", "stripe",
            "salary", "birth", "passport", "phone", "email", "address"};

    private static final String SELECT_SAFE = "-._~*,():!>";

    private FilterTamper() {
    }

    /** True for a GET on /rest/v1/&lt;table&gt; (one segment, not rpc); the query is ignored. */
    static boolean isTableRead(String method, String pathWithQuery) {
        if (method == null || pathWithQuery == null || !method.equalsIgnoreCase("GET")) return false;
        String base = base(pathWithQuery);
        if (!base.startsWith(TABLE_PREFIX)) return false;
        String table = base.substring(TABLE_PREFIX.length());
        return !table.isEmpty() && table.indexOf('/') < 0 && !table.equals("rpc");
    }

    /** The filter parameters, URL-decoded as key=value, in original order. */
    static List<String> filters(String pathWithQuery) {
        List<String> out = new ArrayList<>();
        for (String part : parts(pathWithQuery)) {
            if (part.isEmpty()) continue;
            String key = decode(keyOf(part));
            if (isFilter(key)) out.add(key + "=" + decode(valueOf(part)));
        }
        return out;
    }

    /**
     * The path with every filter and the offset removed and the row count
     * capped at ROW_CAP; everything else is kept byte-for-byte. Null when
     * there is no filter to remove.
     */
    static String withoutFilters(String pathWithQuery) {
        if (pathWithQuery == null) return null;
        List<String> kept = new ArrayList<>();
        boolean anyFilter = false;
        boolean hasLimit = false;
        for (String part : parts(pathWithQuery)) {
            if (part.isEmpty()) continue;
            String key = decode(keyOf(part));
            if (isFilter(key)) {
                anyFilter = true;
            } else if (key.equals("offset")) {
                // dropped
            } else if (key.equals("limit")) {
                hasLimit = true;
                kept.add(limitOk(decode(valueOf(part))) ? part : "limit=" + ROW_CAP);
            } else {
                kept.add(part);
            }
        }
        if (!anyFilter) return null;
        if (!hasLimit) kept.add("limit=" + ROW_CAP);
        return base(pathWithQuery) + "?" + String.join("&", kept);
    }

    /**
     * The path with the top-level column list widened to *, embedded resources
     * kept. Null when there is no select, it is empty, or it already has *.
     */
    static String withSelectAll(String pathWithQuery) {
        if (pathWithQuery == null) return null;
        List<String> parts = parts(pathWithQuery);
        int idx = lastSelect(parts);
        if (idx < 0) return null;
        List<String> items = topLevelItems(decode(valueOf(parts.get(idx))));
        if (items.isEmpty()) return null;
        StringBuilder value = new StringBuilder("*");
        for (String item : items) {
            if (item.equals("*")) return null;
            if (item.indexOf('(') >= 0) value.append(',').append(item);
        }
        List<String> out = new ArrayList<>(parts);
        out.set(idx, "select=" + encodeSelect(value.toString()));
        return base(pathWithQuery) + "?" + String.join("&", out);
    }

    /** The real column names the top-level select asks for (no aliases, casts, JSON paths, embeds or *). */
    static Set<String> selectedColumns(String pathWithQuery) {
        Set<String> out = new LinkedHashSet<>();
        List<String> parts = parts(pathWithQuery);
        int idx = lastSelect(parts);
        if (idx < 0) return out;
        for (String item : topLevelItems(decode(valueOf(parts.get(idx))))) {
            if (item.indexOf('(') >= 0) continue;
            String col = columnOf(item);
            if (!col.isEmpty() && !col.equals("*")) out.add(col);
        }
        return out;
    }

    /** Top-level eq filters as column to value (quotes removed); the last one wins per column. */
    static Map<String, String> eqFilters(String pathWithQuery) {
        Map<String, String> out = new LinkedHashMap<>();
        for (String part : parts(pathWithQuery)) {
            if (part.isEmpty()) continue;
            String key = decode(keyOf(part));
            if (key.isEmpty() || key.indexOf('.') >= 0 || key.equals("and") || key.equals("or")) continue;
            if (!isFilter(key)) continue;
            String value = decode(valueOf(part));
            if (!value.startsWith("eq.")) continue;
            out.put(key, unquote(value.substring(3)));
        }
        return out;
    }

    /** The columns whose names suggest sensitive data, in original order and spelling. */
    static List<String> sensitive(Collection<String> columns) {
        Set<String> out = new LinkedHashSet<>();
        if (columns == null) return new ArrayList<>();
        for (String c : columns) {
            if (c == null) continue;
            String lower = c.toLowerCase(Locale.ROOT);
            for (String s : SENSITIVE_PARTS) {
                if (lower.contains(s)) {
                    out.add(c);
                    break;
                }
            }
        }
        return new ArrayList<>(out);
    }

    // ---- helpers ----

    private static String base(String path) {
        int q = path.indexOf('?');
        return q < 0 ? path : path.substring(0, q);
    }

    /** Raw query parts split on '&' (empty parts included); empty list when there is no query. */
    private static List<String> parts(String path) {
        List<String> out = new ArrayList<>();
        if (path == null) return out;
        int q = path.indexOf('?');
        if (q < 0) return out;
        String query = path.substring(q + 1);
        if (query.isEmpty()) return out;
        int start = 0;
        while (true) {
            int amp = query.indexOf('&', start);
            if (amp < 0) {
                out.add(query.substring(start));
                return out;
            }
            out.add(query.substring(start, amp));
            start = amp + 1;
        }
    }

    private static String keyOf(String part) {
        int eq = part.indexOf('=');
        return eq < 0 ? part : part.substring(0, eq);
    }

    private static String valueOf(String part) {
        int eq = part.indexOf('=');
        return eq < 0 ? "" : part.substring(eq + 1);
    }

    private static boolean isFilter(String key) {
        if (NON_FILTER_KEYS.contains(key)) return false;
        return !(key.endsWith(".order") || key.endsWith(".limit") || key.endsWith(".offset"));
    }

    private static boolean limitOk(String v) {
        if (v.isEmpty() || v.length() > 9) return false;
        for (int i = 0; i < v.length(); i++) {
            if (v.charAt(i) < '0' || v.charAt(i) > '9') return false;
        }
        int n = Integer.parseInt(v);
        return n >= 1 && n <= ROW_CAP;
    }

    private static int lastSelect(List<String> parts) {
        int idx = -1;
        for (int i = 0; i < parts.size(); i++) {
            if (decode(keyOf(parts.get(i))).equals("select")) idx = i;
        }
        return idx;
    }

    /** Trimmed, non-empty top-level select items: commas inside parentheses or double quotes do not split. */
    private static List<String> topLevelItems(String select) {
        List<String> out = new ArrayList<>();
        int depth = 0;
        boolean quoted = false;
        StringBuilder cur = new StringBuilder();
        for (int i = 0; i < select.length(); i++) {
            char c = select.charAt(i);
            if (c == '"') {
                quoted = !quoted;
            } else if (!quoted && c == '(') {
                depth++;
            } else if (!quoted && c == ')' && depth > 0) {
                depth--;
            } else if (!quoted && depth == 0 && c == ',') {
                addItem(out, cur);
                cur.setLength(0);
                continue;
            }
            cur.append(c);
        }
        addItem(out, cur);
        return out;
    }

    private static void addItem(List<String> out, StringBuilder cur) {
        String s = cur.toString().trim();
        if (!s.isEmpty()) out.add(s);
    }

    /** Strips alias, cast, JSON path and quotes from a non-embedded select item. */
    private static String columnOf(String item) {
        int start = 0;
        int end = item.length();
        boolean quoted = false;
        boolean aliasFound = false;
        for (int i = 0; i < item.length(); i++) {
            char c = item.charAt(i);
            if (c == '"') {
                quoted = !quoted;
                continue;
            }
            if (quoted) continue;
            if (c == ':') {
                boolean cast = (i + 1 < item.length() && item.charAt(i + 1) == ':')
                        || (i > 0 && item.charAt(i - 1) == ':');
                if (cast) {
                    end = i;
                    break;
                }
                if (!aliasFound) {
                    aliasFound = true;
                    start = i + 1;
                }
            } else if (c == '-' && i + 1 < item.length() && item.charAt(i + 1) == '>') {
                end = i;
                break;
            }
        }
        if (end < start) return "";
        return unquote(item.substring(start, end).trim());
    }

    private static String unquote(String s) {
        if (s.length() >= 2 && s.charAt(0) == '"' && s.charAt(s.length() - 1) == '"') {
            return s.substring(1, s.length() - 1);
        }
        return s;
    }

    /** Percent-decoding with '+' as space; malformed escapes stay literal. */
    private static String decode(String s) {
        if (s.indexOf('%') < 0 && s.indexOf('+') < 0) return s;
        ByteArrayOutputStream out = new ByteArrayOutputStream(s.length());
        for (int i = 0; i < s.length(); ) {
            char c = s.charAt(i);
            if (c == '+') {
                out.write(' ');
                i++;
            } else if (c == '%' && i + 2 < s.length() && hex(s.charAt(i + 1)) >= 0 && hex(s.charAt(i + 2)) >= 0) {
                out.write(hex(s.charAt(i + 1)) * 16 + hex(s.charAt(i + 2)));
                i += 3;
            } else {
                int cp = s.codePointAt(i);
                byte[] b = new String(Character.toChars(cp)).getBytes(StandardCharsets.UTF_8);
                out.write(b, 0, b.length);
                i += Character.charCount(cp);
            }
        }
        return new String(out.toByteArray(), StandardCharsets.UTF_8);
    }

    private static int hex(char c) {
        return Character.digit(c, 16);
    }

    private static String encodeSelect(String s) {
        StringBuilder sb = new StringBuilder();
        for (byte b : s.getBytes(StandardCharsets.UTF_8)) {
            int v = b & 0xff;
            char c = (char) v;
            boolean safe = v < 0x80 && (Character.isLetterOrDigit(c) || SELECT_SAFE.indexOf(c) >= 0);
            if (safe) {
                sb.append(c);
            } else {
                sb.append('%').append("0123456789ABCDEF".charAt(v >> 4)).append("0123456789ABCDEF".charAt(v & 15));
            }
        }
        return sb.toString();
    }
}
