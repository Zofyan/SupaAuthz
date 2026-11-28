package nl.resync.supaauthz;

import burp.api.montoya.http.message.HttpRequestResponse;

import java.time.LocalTime;
import java.time.format.DateTimeFormatter;

/**
 * One row in the results table. Holds the request/response pairs for display.
 * Who/role strings are snapshots taken when the finding was made, so a later
 * relabel or role change does not rewrite history.
 */
public final class Finding {

    private static final DateTimeFormatter T = DateTimeFormatter.ofPattern("HH:mm:ss");

    public final String time = LocalTime.now().format(T);
    public final String method;
    public final String endpoint;      // path + query
    public final String owner;         // who sent the original, e.g. "Identity 1 (a@x, role admin)"
    public final String replayedAs;    // who we replayed as, or "ANON"
    public final String roles;         // "Identity 1 [admin] → Identity 3 [user]"
    public final String comparison;    // "Anon" / "Same role (user)" / "Cross-role (admin → user)"
    public final String explanation;   // one sentence
    public final Verdict verdict;
    public final int ownerStatus;
    public final int replayStatus;
    public final int ownerLen;
    public final int replayLen;
    public final HttpRequestResponse ownerRR;   // original (identity A)
    public final HttpRequestResponse replayRR;  // replayed (identity B / anon)
    /** Resource key for "intended public" marking (reads and RPC only), or null. */
    public final String resource;
    /** JWT sub of the owner and of the replay identity (null = unknown / anon), for org/role rules. */
    public final String ownerSub;
    public final String replaySub;
    /** Resource for the coverage matrix: like resource, but set for writes too ("other:<path>" if unknown). */
    public final String coverageResource;
    /** Endpoint pattern, filter values stripped: "GET invoices?id=eq.*&select=*". */
    public final String pattern;
    /** True when the original was GET/HEAD: only those are replayed again to fill coverage gaps. */
    public final boolean safeMethod;
    /** Set when the finding arrived while its resource was already marked public: hidden, not discarded. */
    public volatile boolean hiddenAsPublic;

    public Finding(String method, String endpoint, String owner, String replayedAs,
                   String roles, String comparison, String explanation,
                   Verdict verdict, int ownerStatus, int replayStatus,
                   int ownerLen, int replayLen,
                   HttpRequestResponse ownerRR, HttpRequestResponse replayRR, String resource,
                   String ownerSub, String replaySub,
                   String coverageResource, String pattern, boolean safeMethod) {
        this.method = method;
        this.endpoint = endpoint;
        this.owner = owner;
        this.replayedAs = replayedAs;
        this.roles = roles;
        this.comparison = comparison;
        this.explanation = explanation;
        this.verdict = verdict;
        this.ownerStatus = ownerStatus;
        this.replayStatus = replayStatus;
        this.ownerLen = ownerLen;
        this.replayLen = replayLen;
        this.ownerRR = ownerRR;
        this.replayRR = replayRR;
        this.resource = resource;
        this.ownerSub = ownerSub;
        this.replaySub = replaySub;
        this.coverageResource = coverageResource;
        this.pattern = pattern;
        this.safeMethod = safeMethod;
    }

    /** Column key in the coverage matrix: the replay identity's sub, or Coverage.ANON. */
    public String replayKey() {
        if (replaySub != null) return replaySub;
        return "ANON".equals(replayedAs) ? Coverage.ANON : null;
    }
}
