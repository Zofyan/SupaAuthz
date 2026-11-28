package nl.resync.supaauthz;

import java.util.function.Function;

/**
 * What the UI shows for a finding: the original verdict, mapped by the
 * tester's rules. Intended public (INFO) is applied first; then a VULNERABLE
 * replay the org/role rules allow becomes EXPECTED. Findings never change,
 * so editing either rule set re-evaluates everything.
 */
public final class FindingView {

    private final PublicResources pub;
    private final AccessPolicy policy;
    private final Function<String, Identity> identityBySub;

    public FindingView(PublicResources pub, AccessPolicy policy, Function<String, Identity> identityBySub) {
        this.pub = pub;
        this.policy = policy;
        this.identityBySub = identityBySub;
    }

    /** Org/role decision for a user-to-user finding, or null. */
    public AccessPolicy.Decision decision(Finding f) {
        if (f.replaySub == null || f.ownerSub == null) return null;
        return policy.decide(identityBySub.apply(f.ownerSub), identityBySub.apply(f.replaySub), f.resource);
    }

    public Verdict verdict(Finding f) {
        Verdict v = pub.effective(f);
        if (v == Verdict.VULNERABLE) {
            AccessPolicy.Decision d = decision(f);
            if (d != null && d.expected) return Verdict.EXPECTED;
        }
        return v;
    }

    /** Org/role label for leaks ("cross-tenant (Acme → Beta)"), else the original comparison. */
    public String comparison(Finding f) {
        if (f.verdict == Verdict.VULNERABLE && !pub.downgraded(f)) {
            AccessPolicy.Decision d = decision(f);
            if (d != null) return d.label;
        }
        return f.comparison;
    }

    public String explanation(Finding f) {
        String base = pub.explanation(f);
        if (f.verdict != Verdict.VULNERABLE || pub.downgraded(f)) return base;
        AccessPolicy.Decision d = decision(f);
        if (d == null) return base;
        if (d.expected) return "Expected by org/role rules (" + d.reason + "), originally VULNERABLE. " + base;
        return Character.toUpperCase(d.label.charAt(0)) + d.label.substring(1) + ": " + d.reason + ". " + base;
    }
}
