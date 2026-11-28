package nl.resync.supaauthz;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Which Supabase projects (hosts) SupaAuthz may act on.
 *
 * A proxied browser talks to more Supabase projects than the one under test:
 * any other site that happens to be built on Supabase shows up as
 * *.supabase.co traffic too. Replaying against those would be testing a third
 * party, and would send the client's tokens to a host that has no business
 * seeing them. So every host is tracked here and only ACTIVE ones are learned
 * from, replayed against or refreshed against.
 *
 * A host becomes active by itself in two cases, so the single-target case
 * still needs no setup:
 *   - a request to it is in Burp's target scope (or the tester added the host
 *     by hand), or
 *   - it is the first host on which a logged-in user session is seen while no
 *     other project is active yet, and the tester has not chosen by hand.
 * "Host" is the project key from SupabaseDetector.projectKey: host, or
 * host:port for a non-default port.
 * Every other host is recorded as seen and left alone until the tester
 * activates it. A host the tester switched off is never switched on again
 * automatically.
 */
public final class Projects {

    enum State { ACTIVE, SEEN, DISABLED }

    private final Map<String, State> hosts = new LinkedHashMap<>();
    /** Set once the tester ticked or unticked a project: after that, a user session alone activates nothing. */
    private boolean choseByHand;
    private final List<Runnable> listeners = new CopyOnWriteArrayList<>();

    static String norm(String host) {
        return host == null ? "" : host.trim().toLowerCase(Locale.ROOT);
    }

    public boolean isActive(String host) {
        synchronized (hosts) {
            return hosts.get(norm(host)) == State.ACTIVE;
        }
    }

    /**
     * Records a request to a Supabase host and returns whether that host is
     * active afterwards.
     *
     * @param userSession the request carries a logged-in user's bearer token
     * @param inBurpScope the request URL is in Burp's target scope
     */
    public boolean observe(String host, boolean userSession, boolean inBurpScope) {
        String h = norm(host);
        if (h.isEmpty()) return false;
        boolean changed = false;
        boolean active;
        synchronized (hosts) {
            State s = hosts.get(h);
            if (s == State.ACTIVE) return true;
            if (s == State.DISABLED) return false;
            boolean activate = inBurpScope
                    || (userSession && !choseByHand && !hosts.containsValue(State.ACTIVE));
            State next = activate ? State.ACTIVE : State.SEEN;
            if (s != next) {
                hosts.put(h, next);
                changed = true;
            }
            active = activate;
        }
        if (changed) changed();
        return active;
    }

    /** The tester's own choice: wins over the automatic rules from then on. */
    public void setActive(String host, boolean active) {
        String h = norm(host);
        if (h.isEmpty()) return;
        State next = active ? State.ACTIVE : State.DISABLED;
        synchronized (hosts) {
            choseByHand = true;
            if (hosts.get(h) == next) return;
            hosts.put(h, next);
        }
        changed();
    }

    /**
     * What the tester typed into "Add self-hosted host": a host, host:port or a
     * whole URL. Returns "host" or "host:port" in lower case ("" if nothing is
     * left); a default port that follows from the scheme is dropped.
     */
    public static String parseHostInput(String input) {
        String s = norm(input);
        boolean https = s.startsWith("https://");
        boolean http = s.startsWith("http://");
        int scheme = s.indexOf("://");
        if (scheme >= 0) s = s.substring(scheme + 3);
        int at = s.indexOf('@');
        int slash = s.indexOf('/');
        if (at >= 0 && (slash < 0 || at < slash)) s = s.substring(at + 1);
        for (char c : new char[]{'/', '?', '#'}) {
            int i = s.indexOf(c);
            if (i >= 0) s = s.substring(0, i);
        }
        if (https && s.endsWith(":443")) s = s.substring(0, s.length() - 4);
        if (http && s.endsWith(":80")) s = s.substring(0, s.length() - 3);
        while (s.endsWith(".")) s = s.substring(0, s.length() - 1);
        return s;
    }

    /** All known hosts, in the order they were first seen. */
    public List<String> all() {
        synchronized (hosts) {
            return new ArrayList<>(hosts.keySet());
        }
    }

    public List<String> active() {
        List<String> out = new ArrayList<>();
        synchronized (hosts) {
            hosts.forEach((h, s) -> { if (s == State.ACTIVE) out.add(h); });
        }
        return out;
    }

    /** Hosts that were seen (or switched off) and are not acted on. */
    public List<String> ignored() {
        List<String> out = new ArrayList<>();
        synchronized (hosts) {
            hosts.forEach((h, s) -> { if (s != State.ACTIVE) out.add(h); });
        }
        return out;
    }

    public void addListener(Runnable r) {
        listeners.add(r);
    }

    /** Notifies listeners of a change outside this class (the list of self-hosted hosts). */
    public void touch() {
        changed();
    }

    private void changed() {
        for (Runnable r : listeners) r.run();
    }

    // ---- persistence (plain strings; the extension stores them) ----------

    /** "host\tA" (active) / "host\tD" (switched off by the tester) / "*\tM" (the tester chose by hand). Hosts that were only seen are not saved. */
    public List<String> serialise() {
        List<String> out = new ArrayList<>();
        synchronized (hosts) {
            hosts.forEach((h, s) -> {
                if (s == State.ACTIVE) out.add(h + "\tA");
                else if (s == State.DISABLED) out.add(h + "\tD");
            });
            if (choseByHand) out.add("*\tM");
        }
        return out;
    }

    /** Loads saved state without notifying listeners (used at startup). */
    public void load(Collection<String> saved) {
        if (saved == null) return;
        synchronized (hosts) {
            for (String line : saved) {
                if (line == null) continue;
                String[] p = line.split("\t", 2);
                String h = norm(p[0]);
                if (h.isEmpty() || p.length < 2) continue;
                if (p[1].equals("M")) choseByHand = true;
                else if (p[1].equals("A")) hosts.put(h, State.ACTIVE);
                else if (p[1].equals("D")) hosts.put(h, State.DISABLED);
            }
        }
    }
}
