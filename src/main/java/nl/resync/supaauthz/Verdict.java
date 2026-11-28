package nl.resync.supaauthz;

/**
 * Result of comparing a replayed response against the original owner's response.
 */
public enum Verdict {
    SECURE,      // a real denial (4xx), or 2xx with an empty body on a read (RLS filtered every row)
    VULNERABLE,  // another logged-in user received the owner's data
    CRITICAL,    // anonymous (no user session) received the owner's data
    REVIEW,      // 2xx with different data, 1xx/3xx, or an ambiguous 2xx on a write/RPC/storage HEAD
    ERROR,       // replay failed, no response, 5xx, or the replay's token was rejected
                 // (401 "JWT expired"/PGRST301/PGRST303, storage "exp" claim check): nothing concluded
    SKIPPED,     // not sent: the replay identity's token had expired (or was rejected) and could not be refreshed
    EXPECTED,    // display only: a VULNERABLE replay that the org/role rules allow (global identity,
                 // higher role in the same org, or a table marked shared within org). See AccessPolicy.
    INFO         // display only: a CRITICAL/VULNERABLE on a resource marked intended public (see PublicResources).
                 // Findings keep their original verdict; the UI maps it, so unmarking restores it.
}
