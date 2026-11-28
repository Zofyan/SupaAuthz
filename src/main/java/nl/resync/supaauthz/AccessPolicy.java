package nl.resync.supaauthz;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * The tester's model of who may see whose data in a multi-org app:
 *
 *   - a role ranking within an org, low to high ("employee < admin"),
 *   - roles that are global ("global_admin"), or identities flagged Global,
 *   - each identity's org(s): typed by hand, or read from a JWT claim path
 *     ("app_metadata.org_id"); several orgs are comma separated,
 *   - resources marked "shared within org" (peers may read each other's rows).
 *
 * decide() turns a VULNERABLE replay (B got owner A's data) into either
 * EXPECTED, or a labelled finding (cross-tenant, privilege escalation, ...).
 * It is applied at display time, so editing the rules re-evaluates findings.
 *
 * Identities without any org are treated as one tenant, so a single-tenant
 * app with roles works without typing orgs.
 */
public final class AccessPolicy {

    /** Outcome for one (owner, replay identity, resource). */
    public static final class Decision {
        public final boolean expected;
        public final String label;   // short: "cross-tenant (Acme → Beta)"
        public final String reason;  // sentence fragment for the explanation

        Decision(boolean expected, String label, String reason) {
            this.expected = expected;
            this.label = label;
            this.reason = reason;
        }
    }

    private volatile List<String> ranking = Collections.emptyList(); // lower case, low → high
    private volatile Set<String> globalRoles = Collections.emptySet(); // lower case
    private volatile String orgClaimPath;
    private final Map<String, String> orgBySub = new ConcurrentHashMap<>();
    private final Set<String> globalSubs = ConcurrentHashMap.newKeySet();
    private final Set<String> orgShared = ConcurrentHashMap.newKeySet();
    private final List<Runnable> listeners = new CopyOnWriteArrayList<>();

    // ---- configuration ---------------------------------------------------

    /** "employee < admin < owner" or "employee, admin, owner" (low to high). */
    public void setRanking(String text) {
        ranking = parseList(text);
        changed();
    }

    public String rankingText() {
        return String.join(" < ", ranking);
    }

    public List<String> ranking() {
        return ranking;
    }

    /** Comma separated roles that may access everything, e.g. "global_admin, superadmin". */
    public void setGlobalRoles(String text) {
        globalRoles = new LinkedHashSet<>(parseList(text));
        changed();
    }

    public String globalRolesText() {
        return String.join(", ", globalRoles);
    }

    /** Dotted JWT claim path for the org, e.g. "app_metadata.org_id"; blank = none. */
    public void setOrgClaimPath(String path) {
        orgClaimPath = path == null || path.isBlank() ? null : path.trim();
        changed();
    }

    public String orgClaimPath() {
        return orgClaimPath;
    }

    /** Manual org for an identity; blank clears it (falls back to the claim). */
    public void setOrg(String sub, String org) {
        if (sub == null) return;
        if (org == null || org.isBlank()) orgBySub.remove(sub);
        else orgBySub.put(sub, org.trim());
        changed();
    }

    public void setGlobal(String sub, boolean global) {
        if (sub == null) return;
        boolean c = global ? globalSubs.add(sub) : globalSubs.remove(sub);
        if (c) changed();
    }

    public boolean isOrgShared(String resource) {
        return resource != null && orgShared.contains(resource);
    }

    public void markOrgShared(String resource) {
        if (resource != null && orgShared.add(resource)) changed();
    }

    public void unmarkOrgShared(String resource) {
        if (resource != null && orgShared.remove(resource)) changed();
    }

    public List<String> orgSharedResources() {
        List<String> l = new ArrayList<>(orgShared);
        l.sort(String::compareTo);
        return l;
    }

    public void addListener(Runnable r) {
        listeners.add(r);
    }

    private void changed() {
        for (Runnable r : listeners) r.run();
    }

    // ---- persistence (plain strings; the extension stores them) ----------

    /** Serialised manual assignments: "o\t<sub>\t<org>" and "g\t<sub>". */
    public List<String> assignments() {
        List<String> out = new ArrayList<>();
        orgBySub.forEach((s, o) -> out.add("o\t" + s + "\t" + o));
        for (String s : globalSubs) out.add("g\t" + s);
        return out;
    }

    /** Loads saved state without notifying listeners. */
    public void load(String rankingText, String globalRolesText, String claimPath,
                     List<String> assignments, List<String> shared) {
        ranking = parseList(rankingText);
        globalRoles = new LinkedHashSet<>(parseList(globalRolesText));
        orgClaimPath = claimPath == null || claimPath.isBlank() ? null : claimPath.trim();
        if (assignments != null) {
            for (String a : assignments) {
                String[] p = a.split("\t", 3);
                if (p.length == 3 && p[0].equals("o")) orgBySub.put(p[1], p[2]);
                else if (p.length >= 2 && p[0].equals("g")) globalSubs.add(p[1]);
            }
        }
        if (shared != null) for (String k : shared) if (k != null && !k.isBlank()) orgShared.add(k);
    }

    // ---- per identity ----------------------------------------------------

    /** Manual org text, or null. */
    public String manualOrg(Identity id) {
        return id == null ? null : orgBySub.get(id.sub);
    }

    /** Org text from the JWT claim path, or null. */
    public String claimOrg(Identity id) {
        String path = orgClaimPath;
        return id == null || path == null ? null : MiniJson.pathText(id.claims, path);
    }

    /** Effective org text: manual wins over the claim. Null if unknown. */
    public String orgText(Identity id) {
        String m = manualOrg(id);
        return m != null ? m : claimOrg(id);
    }

    /**
     * Effective orgs as the tester typed them or as the claim gave them. Typed
     * text is split on commas; a claim is not, because an org name from a JWT
     * may contain one ("Acme, Inc") and splitting it would merge two tenants
     * that merely share a word.
     */
    List<String> orgNames(Identity id) {
        String manual = manualOrg(id);
        if (manual != null) {
            List<String> out = new ArrayList<>();
            for (String p : manual.split("[<,;\\n]")) if (!p.isBlank()) out.add(p.trim());
            return out;
        }
        String path = orgClaimPath;
        List<String> claim = id == null || path == null ? null : MiniJson.pathList(id.claims, path);
        List<String> out = new ArrayList<>();
        if (claim != null) for (String c : claim) if (c != null && !c.isBlank()) out.add(c.trim());
        return out;
    }

    /** Effective orgs as a set (lower case), empty if unknown. */
    public Set<String> orgs(Identity id) {
        Set<String> out = new LinkedHashSet<>();
        for (String o : orgNames(id)) out.add(o.toLowerCase(Locale.ROOT));
        return out;
    }

    public boolean isManualGlobal(Identity id) {
        return id != null && globalSubs.contains(id.sub);
    }

    public boolean isGlobalByRole(Identity id) {
        if (id == null) return false;
        for (String r : roles(id)) if (globalRoles.contains(r)) return true;
        return false;
    }

    /**
     * The identity's roles, lower case. Usually one; a JWT with
     * app_metadata.roles ["admin","editor"] gives "admin,editor", which counts
     * as both.
     */
    static List<String> roles(Identity id) {
        return parseList(id.effectiveRole());
    }

    public boolean isGlobal(Identity id) {
        return isManualGlobal(id) || isGlobalByRole(id);
    }

    /** Rank of the identity's highest ranked role, or -1 if none of its roles is ranked. */
    public int rank(Identity id) {
        int best = -1;
        for (String r : roles(id)) best = Math.max(best, ranking.indexOf(r));
        return best;
    }

    /** Rank of the identity's lowest ranked role, or -1 if none of its roles is ranked. */
    int lowestRank(Identity id) {
        int low = -1;
        for (String r : roles(id)) {
            int i = ranking.indexOf(r);
            if (i >= 0 && (low < 0 || i < low)) low = i;
        }
        return low;
    }

    /** True once anything is configured; until then findings are left alone. */
    public boolean configured() {
        return !ranking.isEmpty() || !globalRoles.isEmpty() || !globalSubs.isEmpty()
                || !orgBySub.isEmpty() || orgClaimPath != null || !orgShared.isEmpty();
    }

    // ---- the rules -------------------------------------------------------

    /**
     * Decides whether replay identity B getting owner A's data is allowed.
     * Null if the rules have nothing to say (not configured, anon, unknown subs).
     *
     * @param resource the finding's read/RPC resource key (null for writes);
     *                 only used for "shared within org"
     */
    public Decision decide(Identity owner, Identity replay, String resource) {
        if (!configured() || owner == null || replay == null) return null;

        if (isGlobal(replay)) {
            return new Decision(true, "global", replay.label + " is global");
        }
        if (isGlobal(owner)) {
            return new Decision(false, "global → regular",
                    "a non-global identity got data a global identity (" + owner.label + ") sees");
        }

        Set<String> oa = orgs(owner);
        Set<String> ob = orgs(replay);
        String orgName;
        if (oa.isEmpty() && ob.isEmpty()) {
            orgName = null; // single tenant
        } else if (oa.isEmpty() || ob.isEmpty()) {
            Identity missing = oa.isEmpty() ? owner : replay;
            return new Decision(false, "org unknown",
                    "the org of " + missing.label + " is not set, so tenant isolation cannot be judged");
        } else {
            Set<String> common = new LinkedHashSet<>(oa);
            common.retainAll(ob);
            if (common.isEmpty()) {
                String a = orgText(owner), b = orgText(replay);
                return new Decision(false, "cross-tenant (" + a + " → " + b + ")",
                        replay.label + " (org " + b + ") got data of " + owner.label + " (org " + a + ")");
            }
            orgName = displayCase(orgNames(owner), common.iterator().next());
        }
        String where = orgName == null ? "" : " in org " + orgName;

        // The owner counts at its highest role. A replayer with several roles
        // ("employee,manager") may hold the higher one in another org only, so it
        // is only "higher" when even its lowest ranked role outranks the owner.
        int ra = rank(owner);
        int rbHigh = rank(replay);
        int rbLow = lowestRank(replay);
        String roleA = owner.effectiveRole();
        String roleB = replay.effectiveRole();
        boolean sameRole = roleA.equalsIgnoreCase(roleB);
        if (!sameRole && (ra < 0 || rbHigh < 0)) {
            // Nothing says one of these roles is below the other, so the table's mark decides.
            if (isOrgShared(resource)) {
                return new Decision(true, "shared within org",
                        PublicResources.display(resource) + " is marked shared within org" + where);
            }
            String unranked = ra < 0 ? roleA : roleB;
            return new Decision(false, "role not ranked",
                    "role " + unranked + " is not in the ranking, so " + roleA + " vs " + roleB + " cannot be judged");
        }
        if (!sameRole && rbLow > ra) {
            return new Decision(true, "higher role" + where,
                    roleB + " ranks above " + roleA + where);
        }
        if (!sameRole && rbHigh < ra) {
            return new Decision(false, "privilege escalation (" + roleA + " → " + roleB + ")",
                    replay.label + " (" + roleB + ") got data of " + owner.label + " (" + roleA + ")" + where);
        }
        // Same role, or role sets that overlap in rank: peers.
        if (isOrgShared(resource)) {
            return new Decision(true, "shared within org",
                    PublicResources.display(resource) + " is marked shared within org" + where);
        }
        if (!sameRole) {
            return new Decision(false, "same-org peer (" + roleA + " / " + roleB + ")",
                    replay.label + " (" + roleB + ") does not clearly rank above " + owner.label + " (" + roleA + ")" + where
                            + " and got its data");
        }
        return new Decision(false, "same-org peer (" + roleA + ")",
                "two " + roleA + "s" + where + " see each other's data");
    }

    /** The org as the tester typed it (or the claim gave it), matching a lower-case key. */
    private static String displayCase(List<String> names, String lower) {
        for (String p : names) if (p.equalsIgnoreCase(lower)) return p;
        return lower;
    }

    static List<String> parseList(String text) {
        List<String> out = new ArrayList<>();
        if (text == null) return out;
        for (String p : text.split("[<,;\\n]")) {
            String t = p.trim().toLowerCase(Locale.ROOT);
            if (!t.isEmpty() && !out.contains(t)) out.add(t);
        }
        return out;
    }
}
