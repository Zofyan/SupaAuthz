package nl.resync.supaauthz;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Resources the tester marked as intended public (reference tables, public
 * buckets, read-only RPCs). CRITICAL/VULNERABLE findings on them, and REVIEW
 * findings where the replay got data, are shown as INFO, and new ones are suppressed (hidden, not discarded, so unmarking brings
 * them back).
 *
 * Keys come from SupabaseDetector.resourceKey: "table:countries",
 * "table:api.countries" (non-public schema), "rpc:get_stats", "bucket:avatars".
 * Only findings on reads (GET/HEAD) and RPC calls carry a resource, so a write
 * to a public table is never downgraded.
 */
public final class PublicResources {

    private final Set<String> keys = ConcurrentHashMap.newKeySet();
    private final List<Runnable> listeners = new CopyOnWriteArrayList<>();

    public boolean isPublic(String key) {
        return key != null && keys.contains(key);
    }

    public void mark(String key) {
        if (key != null && keys.add(key)) changed();
    }

    public void unmark(String key) {
        if (key != null && keys.remove(key)) changed();
    }

    /** Loads saved keys without notifying listeners (used at startup). */
    public void load(Collection<String> saved) {
        if (saved == null) return;
        for (String k : saved) if (k != null && !k.isBlank()) keys.add(k);
    }

    public List<String> all() {
        List<String> out = new ArrayList<>(keys);
        out.sort(String::compareTo);
        return out;
    }

    public int size() {
        return keys.size();
    }

    public void addListener(Runnable r) {
        listeners.add(r);
    }

    private void changed() {
        for (Runnable r : listeners) r.run();
    }

    // ---- verdict mapping -------------------------------------------------

    static boolean isLeak(Verdict v) {
        return v == Verdict.CRITICAL || v == Verdict.VULNERABLE;
    }

    /**
     * True if this finding is shown as INFO because its resource is marked
     * public: a leak, or a REVIEW where the replay got data (2xx). On a table
     * that anyone may read, "different rows, check by hand" is noise as well.
     */
    public boolean downgraded(Finding f) {
        if (!isPublic(f.resource)) return false;
        return isLeak(f.verdict)
                || (f.verdict == Verdict.REVIEW && f.replayStatus >= 200 && f.replayStatus < 300);
    }

    /** Verdict to show: INFO for a downgraded finding, else the original. */
    public Verdict effective(Finding f) {
        return downgraded(f) ? Verdict.INFO : f.verdict;
    }

    /** Explanation to show; a downgraded finding says why and what it originally was. */
    public String explanation(Finding f) {
        if (!downgraded(f)) return f.explanation;
        return "Marked as intended public (" + display(f.resource) + "), originally " + f.verdict + ". " + f.explanation;
    }

    /** "table countries", "RPC get_stats", "bucket avatars". */
    public static String display(String key) {
        if (key == null) return "";
        int c = key.indexOf(':');
        if (c < 0) return key;
        String kind = key.substring(0, c);
        String name = key.substring(c + 1);
        switch (kind) {
            case "table": return "table " + name;
            case "rpc": return "RPC " + name;
            case "bucket": return "bucket " + name;
            case "function": return "edge function " + name;
            default: return key;
        }
    }
}
