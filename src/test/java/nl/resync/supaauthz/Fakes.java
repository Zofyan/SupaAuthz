package nl.resync.supaauthz;

import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

/** Test helpers: Proxy based fakes of the few Montoya methods the code uses, and a JWT builder. */
final class Fakes {

    private Fakes() {}

    @SuppressWarnings("unchecked")
    private static <T> T proxy(Class<T> type, String name, Map<String, java.util.function.Function<Object[], Object>> impl) {
        InvocationHandler h = (p, m, a) -> {
            java.util.function.Function<Object[], Object> f = impl.get(m.getName());
            if (f != null) return f.apply(a);
            switch (m.getName()) {
                case "toString": return name;
                case "hashCode": return System.identityHashCode(p);
                case "equals": return p == a[0];
                default: throw new UnsupportedOperationException(type.getSimpleName() + "." + m.getName());
            }
        };
        return (T) Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, h);
    }

    static ByteArray bytes(byte[] b) {
        Map<String, java.util.function.Function<Object[], Object>> m = new HashMap<>();
        m.put("getBytes", a -> b.clone());
        m.put("length", a -> b.length);
        return proxy(ByteArray.class, "ByteArray", m);
    }

    static HttpResponse response(int status, String body) {
        return response(status, body.getBytes(StandardCharsets.UTF_8), new HashMap<>());
    }

    static HttpResponse response(int status, String body, String headerName, String headerValue) {
        Map<String, String> h = new HashMap<>();
        h.put(headerName.toLowerCase(Locale.ROOT), headerValue);
        return response(status, body.getBytes(StandardCharsets.UTF_8), h);
    }

    static HttpResponse response(int status, byte[] body) {
        return response(status, body, new HashMap<>());
    }

    /** Empty-bodied response with a Content-Range header (HEAD on PostgREST). */
    static HttpResponse headResponse(int status, String contentRange) {
        Map<String, String> h = new HashMap<>();
        if (contentRange != null) h.put("content-range", contentRange);
        return response(status, new byte[0], h);
    }

    private static HttpResponse response(int status, byte[] body, Map<String, String> headers) {
        Map<String, java.util.function.Function<Object[], Object>> m = new HashMap<>();
        m.put("statusCode", a -> (short) status);
        m.put("body", a -> bytes(body));
        m.put("bodyToString", a -> new String(body, StandardCharsets.UTF_8));
        m.put("headerValue", a -> headers.get(((String) a[0]).toLowerCase(Locale.ROOT)));
        return proxy(HttpResponse.class, "HttpResponse(" + status + ")", m);
    }

    static HttpRequest request(String method, String host, String pathWithQuery) {
        return request(method, host, pathWithQuery, "", new HashMap<>());
    }

    static HttpRequest request(String method, String host, String pathWithQuery, String body) {
        return request(method, host, pathWithQuery, body, new HashMap<>());
    }

    static HttpRequest request(String method, String host, String pathWithQuery, String body, Map<String, String> headers) {
        return request(method, host, 443, true, pathWithQuery, body, headers);
    }

    /** A request to a host on a given port, for local / self-hosted projects. */
    static HttpRequest requestOn(String host, int port, boolean secure, String pathWithQuery) {
        return request("GET", host, port, secure, pathWithQuery, "", new HashMap<>());
    }

    static HttpRequest request(String method, String host, int port, boolean secure, String pathWithQuery,
                               String body, Map<String, String> headers) {
        Map<String, String> lower = new HashMap<>();
        headers.forEach((k, v) -> lower.put(k.toLowerCase(Locale.ROOT), v));
        Map<String, java.util.function.Function<Object[], Object>> svc = new HashMap<>();
        svc.put("host", a -> host);
        svc.put("port", a -> port);
        svc.put("secure", a -> secure);
        HttpService service = proxy(HttpService.class, "HttpService(" + host + ")", svc);
        Map<String, java.util.function.Function<Object[], Object>> m = new HashMap<>();
        m.put("httpService", a -> service);
        m.put("path", a -> pathWithQuery);
        m.put("method", a -> method);
        m.put("bodyToString", a -> body);
        m.put("headerValue", a -> lower.get(((String) a[0]).toLowerCase(Locale.ROOT)));
        return proxy(HttpRequest.class, method + " " + pathWithQuery, m);
    }

    // ---- JWTs ---------------------------------------------------------------

    static String b64(String s) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(s.getBytes(StandardCharsets.UTF_8));
    }

    /** base64url(header).base64url(payload).sig - signatures are never verified. */
    static String jwt(String payloadJson) {
        return b64("{\"alg\":\"HS256\",\"typ\":\"JWT\"}") + "." + b64(payloadJson) + ".sig";
    }

    static String userJwt(String sub, long exp) {
        return jwt("{\"sub\":\"" + sub + "\",\"role\":\"authenticated\",\"exp\":" + exp + "}");
    }

    static String userJwt(String sub, long exp, String extraTopLevel) {
        return jwt("{\"sub\":\"" + sub + "\"," + extraTopLevel + ",\"role\":\"authenticated\",\"exp\":" + exp + "}");
    }

    static String anonJwt() {
        return jwt("{\"role\":\"anon\",\"iss\":\"supabase\",\"exp\":4000000000}");
    }

    static String anonJwt(String marker) {
        return jwt("{\"role\":\"anon\",\"iss\":\"supabase\",\"ref\":\"" + marker + "\",\"exp\":4000000000}");
    }

    static String serviceRoleJwt() {
        return jwt("{\"role\":\"service_role\",\"iss\":\"supabase\",\"exp\":4000000000}");
    }

    /** An identity without going through IdentityStore. */
    static Identity identity(String sub, String label, String role) {
        Identity i = new Identity(sub, label);
        i.role = "authenticated";
        i.appRole = role;
        i.appRoleSource = "app_metadata";
        return i;
    }
}
