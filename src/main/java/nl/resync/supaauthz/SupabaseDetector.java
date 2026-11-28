package nl.resync.supaauthz;

import burp.api.montoya.http.message.requests.HttpRequest;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArraySet;

/**
 * Decides whether a request is a Supabase data-plane call worth testing.
 * Hosted projects live on *.supabase.co; self-hosted / Lovable-with-custom-domain
 * can be added via extraHosts.
 */
public final class SupabaseDetector {

    /** Custom hosts for self-hosted Supabase (added from the UI). */
    public final Set<String> extraHosts = new CopyOnWriteArraySet<>();

    private static final String OBJECT = "/storage/v1/object/";
    private static final String RENDER = "/storage/v1/render/image/";
    private static final String FUNCTIONS = "/functions/v1/";

    private static final String STORAGE_HOST_SUFFIX = ".storage.supabase.co";

    /** Bare lower-case host name of the request's target, "" if unknown. */
    public static String hostName(HttpRequest req) {
        try {
            return req == null || req.httpService() == null ? "" : Projects.norm(req.httpService().host());
        } catch (RuntimeException e) {
            return "";
        }
    }

    /**
     * The project a request goes to: the key everything is pinned to (active
     * projects, identities, anon keys). See projectKey(HttpService).
     */
    public static String host(HttpRequest req) {
        try {
            return req == null ? "" : projectKey(req.httpService());
        } catch (RuntimeException e) {
            return "";
        }
    }

    /**
     * Project key of a service: the lower-case host, plus ":port" when the port
     * is not the default one. Two local or self-hosted projects on one machine
     * (10.0.0.5:8000 and 10.0.0.5:9000) are different projects. The dedicated
     * storage host of a hosted project (<ref>.storage.supabase.co) belongs to
     * <ref>.supabase.co and gets that key.
     */
    public static String projectKey(burp.api.montoya.http.HttpService s) {
        if (s == null || s.host() == null) return "";
        String name = Projects.norm(s.host());
        if (name.isEmpty()) return "";
        if (name.endsWith(STORAGE_HOST_SUFFIX)) {
            name = name.substring(0, name.length() - STORAGE_HOST_SUFFIX.length()) + ".supabase.co";
        }
        int port = s.port();
        boolean dflt = port <= 0 || (s.secure() ? port == 443 : port == 80);
        return dflt ? name : name + ":" + port;
    }

    public boolean isSupabaseHost(HttpRequest req) {
        String name = hostName(req);
        if (name.isEmpty()) return false;
        return name.endsWith(".supabase.co") || isExtraHost(req);
    }

    /** True for a host the tester added by hand, as "host" (any port) or "host:port". */
    public boolean isExtraHost(HttpRequest req) {
        String name = hostName(req);
        if (name.isEmpty()) return false;
        String key = host(req);
        for (String h : extraHosts) {
            String e = Projects.norm(h);
            if (!e.isEmpty() && (e.equals(name) || e.equals(key))) return true;
        }
        return false;
    }

    /**
     * True if this endpoint verifies the bearer JWT before answering, so a
     * request to it that did not fail proves its token is genuine. PostgREST
     * always does. Storage does, except for public-bucket and signed URLs and
     * the info/upload variants built on them. Of auth, only the endpoints that
     * act on the logged-in user do; /token, /signup, /settings, /otp, /recover,
     * /verify and the OAuth redirects ignore the bearer.
     */
    public boolean verifiesBearer(HttpRequest req) {
        if (!isSupabaseHost(req)) return false;
        String p = req.path();
        int q = p.indexOf('?');
        String path = q >= 0 ? p.substring(0, q) : p;
        if (path.startsWith("/rest/v1/")) return true;
        if (path.equals("/auth/v1/user") || path.equals("/auth/v1/logout") || path.equals("/auth/v1/reauthenticate")
                || path.equals("/auth/v1/factors") || path.startsWith("/auth/v1/factors/")) return true;
        String[] seg = storageSegments(path);
        if (seg == null || seg.length == 0) return false;
        String a = seg[0];
        return !(a.equals("public") || a.equals("sign") || a.equals("upload") || a.equals("info"));
    }

    /** rest/rpc/storage reads and writes — the things RLS is supposed to protect. */
    public boolean isDataRequest(HttpRequest req) {
        if (!isSupabaseHost(req)) return false;
        String path = req.path();
        return path.startsWith("/rest/v1/")            // PostgREST tables + /rpc
            || path.startsWith("/storage/v1/object")   // storage objects
            || path.startsWith(RENDER);                // image transformations of storage objects
    }

    /**
     * Edge Functions: /functions/v1/<name>. Never auto-tested (a function can do
     * anything, on any method), but recorded for coverage: a function usually
     * runs with the service_role key, so its own checks are the only
     * authorization there is.
     */
    public boolean isFunction(HttpRequest req) {
        return isSupabaseHost(req) && req.path().startsWith(FUNCTIONS);
    }

    /**
     * True for requests that only read: GET, HEAD, and the one storage read that
     * is a POST (supabase-js storage.list() posts to /storage/v1/object/list/<bucket>).
     * Never true for an Edge Function, whatever its method.
     */
    public boolean isReadOnly(HttpRequest req) {
        if (isFunction(req)) return false; // a function can do anything, also on GET
        if (isSafeMethod(req)) return true;
        return "POST".equalsIgnoreCase(req.method()) && isSupabaseHost(req)
                && req.path().startsWith(OBJECT + "list/");
    }

    /**
     * Storage URLs that hand out the same content to everyone on purpose: a
     * public-bucket URL, or a signed URL (the token in the URL is the access
     * grant). Returns what it is, or null. Getting the same bytes as another
     * identity proves nothing about RLS there.
     */
    public String publicByDesign(HttpRequest req) {
        if (!isSupabaseHost(req) || !isSafeMethod(req)) return null;
        String p = req.path();
        int q = p.indexOf('?');
        String path = q >= 0 ? p.substring(0, q) : p;
        String query = q >= 0 ? p.substring(q + 1) : "";
        String[] seg = storageSegments(path);
        if (seg == null || qualifiers(seg) != 1) return null;
        if (seg[0].equals("public")) return "a public-bucket URL";
        if (seg[0].equals("sign") && ("&" + query).contains("&token=")) return "a signed URL (the token in the URL grants access)";
        return null;
    }

    /** True for a signed storage URL (see publicByDesign). */
    public boolean isSignedUrl(HttpRequest req) {
        String why = publicByDesign(req);
        return why != null && why.startsWith("a signed URL");
    }

    /** Path segments after /storage/v1/object/ or /storage/v1/render/image/, or null for any other path. */
    static String[] storageSegments(String path) {
        String rest;
        if (path.startsWith(OBJECT)) rest = path.substring(OBJECT.length());
        else if (path.startsWith(RENDER)) rest = path.substring(RENDER.length());
        else return null;
        return rest.split("/");
    }

    /**
     * How many leading segments are qualifiers rather than the bucket:
     * public/, authenticated/, sign/, list/, info/[public|authenticated]/, upload/sign/.
     * A qualifier only counts when enough segments follow it, so a bucket that
     * is itself named "public" (GET object/public/logo.png) is not mistaken for one.
     */
    static int qualifiers(String[] seg) {
        if (seg.length == 0) return 0;
        String a = seg[0];
        if ((a.equals("public") || a.equals("authenticated") || a.equals("sign")) && seg.length >= 3) return 1;
        if (a.equals("list") && seg.length >= 2) return 1;
        if (a.equals("info") && seg.length >= 3) {
            return seg.length >= 4 && (seg[1].equals("public") || seg[1].equals("authenticated")) ? 2 : 1;
        }
        if (a.equals("upload") && seg.length >= 4 && seg[1].equals("sign")) return 2;
        return 0;
    }

    /** PostgREST function calls: /rest/v1/rpc/<fn>. Usually POST, can have side effects. */
    public boolean isRpc(HttpRequest req) {
        return isSupabaseHost(req) && req.path().startsWith("/rest/v1/rpc/");
    }

    /**
     * Storage object content (download / HEAD / public / authenticated). These
     * are compared byte for byte. Excludes the JSON endpoints under
     * /storage/v1/object (list/, sign/), which use the normal JSON rules.
     */
    public boolean isStorageObject(HttpRequest req) {
        if (!isSupabaseHost(req)) return false;
        String path = req.path();
        if (path.startsWith(RENDER)) return true;
        if (!path.startsWith(OBJECT)) return false;
        String rest = path.substring(OBJECT.length());
        return !(rest.startsWith("list/") || rest.startsWith("sign/") || rest.startsWith("upload/sign/"));
    }

    /** Anything under /storage/v1/ (object content and the JSON endpoints). */
    public boolean isStorage(HttpRequest req) {
        return isSupabaseHost(req) && req.path().startsWith("/storage/v1/");
    }

    /**
     * The resource a request touches, for "intended public" marking:
     * "table:<name>", "rpc:<fn>" or "bucket:<bucket>", with "<schema>." before
     * the name when Accept-Profile / Content-Profile selects a non-public schema.
     * Null for anything else (auth, storage move/copy, unknown paths).
     */
    public String resourceKey(HttpRequest req) {
        if (!isSupabaseHost(req)) return null;
        String profile = req.headerValue("Accept-Profile");
        if (profile == null || profile.isBlank()) profile = req.headerValue("Content-Profile");
        return resourceKey(req.path(), profile);
    }

    /** Pure version of resourceKey(HttpRequest), for the path (with or without query). */
    static String resourceKey(String pathWithQuery, String profile) {
        if (pathWithQuery == null) return null;
        int q = pathWithQuery.indexOf('?');
        String path = q >= 0 ? pathWithQuery.substring(0, q) : pathWithQuery;
        String schema = profile == null || profile.isBlank() || profile.trim().equalsIgnoreCase("public")
                ? "" : profile.trim() + ".";

        if (path.startsWith("/rest/v1/rpc/")) {
            String fn = firstSegment(path.substring("/rest/v1/rpc/".length()));
            return fn == null ? null : "rpc:" + schema + fn;
        }
        if (path.startsWith("/rest/v1/")) {
            String table = firstSegment(path.substring("/rest/v1/".length()));
            return table == null || table.equals("rpc") ? null : "table:" + schema + table;
        }
        if (path.startsWith(FUNCTIONS)) {
            String fn = firstSegment(path.substring(FUNCTIONS.length()));
            return fn == null ? null : "function:" + fn;
        }
        String[] seg = storageSegments(path);
        if (seg != null) {
            int i = qualifiers(seg);
            if (i >= seg.length || seg[i].isEmpty()) return null;
            if (i == 0 && seg.length == 1 && (seg[0].equals("move") || seg[0].equals("copy"))) return null; // bucket is in the body
            return "bucket:" + decode(seg[i]);
        }
        return null;
    }

    /**
     * Resource key for coverage: like resourceKey, but every data request gets
     * one (storage move/copy and unknown paths become "other:<path>").
     */
    public String coverageResource(HttpRequest req) {
        String k = resourceKey(req);
        if (k != null) return k;
        String p = req.path();
        int q = p.indexOf('?');
        return "other:" + (q >= 0 ? p.substring(0, q) : p);
    }

    /**
     * How many rows a read asked for at most: its limit parameter or Range
     * header, Integer.MAX_VALUE when it asked for everything, and 0 when it
     * starts at an offset (then the response is a window, and what is not in
     * it proves nothing).
     */
    public static int pageLimit(HttpRequest req) {
        String range = null;
        try {
            range = req.headerValue("Range");
        } catch (RuntimeException ignored) {
            // no headers on this request
        }
        return pageLimit(req.path(), range);
    }

    static int pageLimit(String pathWithQuery, String rangeHeader) {
        int limit = Integer.MAX_VALUE;
        int q = pathWithQuery == null ? -1 : pathWithQuery.indexOf('?');
        if (q >= 0) {
            for (String part : pathWithQuery.substring(q + 1).split("&")) {
                int eq = part.indexOf('=');
                if (eq < 0) continue;
                String key = decodeForm(part.substring(0, eq));
                String val = decodeForm(part.substring(eq + 1)).trim();
                if (key.equals("offset")) {
                    if (!val.equals("0") && !val.isEmpty()) return 0;
                } else if (key.equals("limit")) {
                    try {
                        limit = Math.min(limit, Math.max(0, Integer.parseInt(val)));
                    } catch (NumberFormatException e) {
                        return 0; // cannot tell what was asked for
                    }
                }
            }
        }
        if (rangeHeader != null && !rangeHeader.isBlank()) {
            // "0-24": rows 0 to 24. An open end ("0-") asks for everything.
            String r = rangeHeader.trim();
            int dash = r.indexOf('-');
            try {
                long from = Long.parseLong((dash < 0 ? r : r.substring(0, dash)).trim());
                if (from > 0) return 0;
                String to = dash < 0 ? "" : r.substring(dash + 1).trim();
                if (!to.isEmpty()) limit = (int) Math.min(limit, Math.max(0, Long.parseLong(to) + 1));
            } catch (NumberFormatException e) {
                return 0;
            }
        }
        return limit;
    }

    /** Endpoint pattern of a request: method plus URL with filter values stripped. See endpointPattern(...). */
    public String endpointPattern(HttpRequest req) {
        String profile = req.headerValue("Accept-Profile");
        if (profile == null || profile.isBlank()) profile = req.headerValue("Content-Profile");
        String body = isRpc(req) && !isSafeMethod(req) ? req.bodyToString() : null;
        return endpointPattern(req.method(), req.path(), profile, body);
    }

    /** Query parameters whose value is the shape of the request, not a filter value: kept as is. */
    private static final Set<String> SHAPE_PARAMS = Set.of("select", "columns", "on_conflict");

    /** PostgREST filter operators, optionally with a modifier: eq(any), like(all), fts(english). */
    private static final String OPS = "(?:eq|neq|gt|gte|lt|lte|like|ilike|match|imatch|in|is|isdistinct"
            + "|fts|plfts|phfts|wfts|cs|cd|ov|sl|sr|nxr|nxl|adj)(?:\\([a-z0-9_]+\\))?";
    private static final java.util.regex.Pattern OP = java.util.regex.Pattern.compile(OPS);
    /** One term inside or=(...) / and=(...): column.[not.]op.value, value possibly quoted, {..} or (..). */
    private static final java.util.regex.Pattern LOGIC_TERM = java.util.regex.Pattern.compile(
            "([^,()]+?)\\.(not\\.)?(" + OPS + ")\\.(\"(?:[^\"\\\\]|\\\\.)*\"|\\{[^}]*\\}|\\([^)]*\\)|[^,()]*)");

    /**
     * "GET invoices?id=eq.*&select=*,customer(*)", "POST rpc/get_invoice {invoice_id}",
     * "GET object/public/avatars/*". Filter values become *, operators stay
     * (eq/in/is/not.eq...), and/or groups keep their structure, query
     * parameters are sorted, select/columns/on_conflict keep their value,
     * storage object paths are cut after the bucket, and RPC POST bodies are
     * reduced to their top-level argument names. Non-public schemas are
     * prefixed ("api.invoices"). Everything is shown URL-decoded.
     */
    static String endpointPattern(String method, String pathWithQuery, String profile, String rpcBody) {
        if (pathWithQuery == null) return method;
        int q = pathWithQuery.indexOf('?');
        String path = q >= 0 ? pathWithQuery.substring(0, q) : pathWithQuery;
        String query = q >= 0 ? pathWithQuery.substring(q + 1) : "";
        String schema = profile == null || profile.isBlank() || profile.trim().equalsIgnoreCase("public")
                ? "" : profile.trim() + ".";
        String m = method == null ? "" : method.toUpperCase();

        String shown;
        if (path.startsWith("/rest/v1/rpc/")) {
            shown = "rpc/" + schema + decode(path.substring("/rest/v1/rpc/".length()));
        } else if (path.startsWith("/rest/v1/")) {
            shown = schema + decode(path.substring("/rest/v1/".length()));
        } else if (storageSegments(path) != null) {
            String[] seg = storageSegments(path);
            StringBuilder sb = new StringBuilder(path.startsWith(RENDER) ? "render/image" : "object");
            int quals = qualifiers(seg);
            int i = 0;
            while (i < quals) sb.append('/').append(seg[i++]);
            if (i < seg.length) sb.append('/').append(decode(seg[i++]));  // bucket, or move/copy
            if (i < seg.length) sb.append("/*");                            // object path
            shown = sb.toString();
        } else if (path.startsWith(FUNCTIONS)) {
            shown = "functions/" + decode(path.substring(FUNCTIONS.length()));
        } else {
            shown = decode(path);
        }

        List<String> params = new ArrayList<>();
        if (!query.isEmpty()) {
            for (String part : query.split("&")) {
                if (part.isEmpty()) continue;
                int eq = part.indexOf('=');
                String key = decodeForm(eq >= 0 ? part.substring(0, eq) : part);
                String val = eq >= 0 ? decodeForm(part.substring(eq + 1)) : null;
                params.add(val == null ? key : key + "=" + stripFilterValue(key, val));
            }
            Collections.sort(params);
        }
        String out = m + " " + shown + (params.isEmpty() ? "" : "?" + String.join("&", params));
        if (rpcBody != null) {
            List<String> args = topLevelKeys(rpcBody);
            if (args != null) out += " {" + String.join(", ", args) + "}";
        }
        return out;
    }

    /**
     * id=eq.42 → eq.*, not.in.(1,2) → not.in.*, or=(a.eq.1,and(b.is.null,c.gt.5)) →
     * (a.eq.*,and(b.is.*,c.gt.*)). limit, offset, order and anything that is not
     * a known operator become *.
     */
    static String stripFilterValue(String key, String val) {
        String bareKey = key.contains(".") ? key.substring(key.lastIndexOf('.') + 1) : key;
        if (SHAPE_PARAMS.contains(key)) return val;
        if (bareKey.equals("or") || bareKey.equals("and")) {
            java.util.regex.Matcher mm = LOGIC_TERM.matcher(val);
            StringBuilder sb = new StringBuilder();
            boolean any = false;
            while (mm.find()) {
                any = true;
                String col = mm.group(1);
                String neg = mm.group(2) == null ? "" : mm.group(2);
                String rep = col + "." + neg + mm.group(3) + ".*";
                mm.appendReplacement(sb, java.util.regex.Matcher.quoteReplacement(rep));
            }
            if (!any) return "*";
            mm.appendTail(sb);
            return sb.toString();
        }
        String prefix = "";
        String v = val;
        if (v.startsWith("not.")) { prefix = "not."; v = v.substring(4); }
        int dot = v.indexOf('.');
        if (dot <= 0) return "*"; // limit=10, offset=20, order=..., plain RPC GET args
        String op = v.substring(0, dot);
        if (!OP.matcher(op).matches()) return "*";
        return prefix + op + ".*";
    }

    /** Top-level keys of a JSON object body, in order; null if it is not an object. */
    static List<String> topLevelKeys(String json) {
        if (json == null) return null;
        String s = json.trim();
        if (!s.startsWith("{")) return null;
        List<String> keys = new ArrayList<>();
        int depth = 0;
        boolean expectKey = false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '"') {
                int j = i + 1;
                StringBuilder sb = new StringBuilder();
                while (j < s.length() && s.charAt(j) != '"') {
                    if (s.charAt(j) == '\\' && j + 1 < s.length()) j++;
                    sb.append(s.charAt(j));
                    j++;
                }
                if (depth == 1 && expectKey) {
                    keys.add(sb.toString());
                    expectKey = false;
                }
                i = j;
            } else if (c == '{' || c == '[') {
                depth++;
                if (depth == 1) expectKey = true;
            } else if (c == '}' || c == ']') {
                depth--;
            } else if (c == ',' && depth == 1) {
                expectKey = true;
            }
        }
        return keys;
    }

    private static String decodeForm(String s) {
        try {
            return java.net.URLDecoder.decode(s, java.nio.charset.StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return s;
        }
    }

    private static String firstSegment(String rest) {
        int slash = rest.indexOf('/');
        String s = slash >= 0 ? rest.substring(0, slash) : rest;
        return s.isEmpty() ? null : decode(s);
    }

    private static String decode(String s) {
        try {
            return java.net.URLDecoder.decode(s.replace("+", "%2B"), java.nio.charset.StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return s;
        }
    }

    public boolean isAuthRequest(HttpRequest req) {
        return isSupabaseHost(req) && req.path().startsWith("/auth/v1/");
    }

    /** POST /auth/v1/token?grant_type=refresh_token (supabase-js refreshing a session). */
    public boolean isRefreshRequest(HttpRequest req) {
        if (!isAuthRequest(req) || !"POST".equalsIgnoreCase(req.method())) return false;
        String p = req.path();
        return p.startsWith("/auth/v1/token") && p.contains("grant_type=refresh_token");
    }

    /** POST /auth/v1/logout (supabase-js signOut). */
    public boolean isLogoutRequest(HttpRequest req) {
        return isAuthRequest(req) && "POST".equalsIgnoreCase(req.method())
                && req.path().startsWith("/auth/v1/logout");
    }

    public boolean isSafeMethod(HttpRequest req) {
        String m = req.method().toUpperCase();
        return m.equals("GET") || m.equals("HEAD");
    }

    public static Set<String> emptySet() {
        return Collections.emptySet();
    }
}
