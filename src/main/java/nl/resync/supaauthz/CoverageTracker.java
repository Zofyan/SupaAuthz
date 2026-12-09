package nl.resync.supaauthz;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Every Supabase data request seen in Proxy/Repeater traffic, whether or not it
 * was tested, grouped by (resource, endpoint pattern, who sent it). Findings say
 * what was tested; this says what exists, so the coverage view can list
 * resources that were seen but never tested, and why.
 *
 * Thread-safe: the engine records from Burp's threads, the UI takes snapshots.
 */
public final class CoverageTracker {

    /** Sender key for a request without a user session (anon key only, or no Authorization). */
    public static final String NO_SESSION = "\u0000anon-session";
    /** Sender key for a request with a bearer that is not a known user (cookie/SSR proxy, other token). */
    public static final String UNKNOWN_SESSION = "\u0000unknown-session";

    /** Bound on distinct (resource, pattern, sender) entries, in case normalisation misses an ID in a path. */
    static final int MAX_ENTRIES = 5000;

    /** Why a seen request was not replayed. Null reason = it was submitted for testing (or already tested). */
    public static final String R_NO_SESSION = "no user session (anon key only)";
    public static final String R_UNKNOWN_SESSION = "no recognised user session";
    public static final String R_WRITE = "write, not auto-tested";
    public static final String R_RPC = "RPC call, auto-test RPC off";
    public static final String R_AUTOTEST_OFF = "auto-test off";
    public static final String R_FUNCTION = "edge function, never auto-tested";
    public static final String R_LARGE_BODY = "large request body, not auto-tested";
    public static String ownerStatus(int status) {
        return "owner got " + (status == 0 ? "no response" : String.valueOf(status));
    }

    /** One (resource, pattern, sender) bucket. */
    public static final class Obs {
        public final String resource;
        public final String pattern;
        public final String method;
        public final String sender;  // identity sub, NO_SESSION or UNKNOWN_SESSION
        public int count;
        public int submitted;        // handed to the replay engine (or deduplicated as already tested)
        public final Map<String, Integer> notTested = new TreeMap<>();
        public final TreeSet<Integer> statuses = new TreeSet<>();
        public String lastEndpoint;  // path + query of the latest request, for "where to click"
        public long lastSeen;

        Obs(String resource, String pattern, String method, String sender) {
            this.resource = resource;
            this.pattern = pattern;
            this.method = method;
            this.sender = sender;
        }

        Obs copy() {
            Obs o = new Obs(resource, pattern, method, sender);
            o.count = count;
            o.submitted = submitted;
            o.notTested.putAll(notTested);
            o.statuses.addAll(statuses);
            o.lastEndpoint = lastEndpoint;
            o.lastSeen = lastSeen;
            return o;
        }
    }

    private final Map<String, Obs> entries = new LinkedHashMap<>();
    private final List<Runnable> listeners = new CopyOnWriteArrayList<>();
    private volatile boolean overflow;

    /**
     * Records one data request.
     * @param sender identity sub, NO_SESSION or UNKNOWN_SESSION
     * @param notTestedReason why it was not replayed, or null if it was handed to the engine
     */
    public void observe(String resource, String pattern, String method, String sender,
                        String endpoint, int status, String notTestedReason) {
        if (resource == null || pattern == null || sender == null) return;
        String key = resource + "\u0001" + pattern + "\u0001" + sender;
        synchronized (this) {
            Obs o = entries.get(key);
            if (o == null) {
                if (entries.size() >= MAX_ENTRIES) {
                    overflow = true;
                    return;
                }
                o = new Obs(resource, pattern, method == null ? "" : method.toUpperCase(), sender);
                entries.put(key, o);
            }
            o.count++;
            if (notTestedReason == null) o.submitted++;
            else o.notTested.merge(notTestedReason, 1, Integer::sum);
            o.statuses.add(status);
            o.lastEndpoint = endpoint;
            o.lastSeen = System.currentTimeMillis();
        }
        for (Runnable r : listeners) r.run();
    }

    public synchronized List<Obs> snapshot() {
        List<Obs> out = new ArrayList<>(entries.size());
        for (Obs o : entries.values()) out.add(o.copy());
        return out;
    }

    public boolean overflowed() {
        return overflow;
    }

    public void clear() {
        synchronized (this) {
            entries.clear();
            overflow = false;
        }
        for (Runnable r : listeners) r.run();
    }

    public void addListener(Runnable r) {
        listeners.add(r);
    }
}
