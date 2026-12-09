# SupaAuthz

A Burp Suite extension (Montoya API) for testing RLS and authorization in Lovable / Supabase apps, with as little setup as possible.

It only replays sessions you logged into yourself. It never forges or escalates anything: it puts one valid bearer token in place of another, sends the request again and compares the responses.

Built and maintained by [Resync](https://re-sync.nl), manual penetration testing for web apps and APIs, including [pentests for Lovable and Supabase apps](https://re-sync.nl/lovable-pentest/). Open source under the Apache License 2.0.

## Install

**Quick:** download `supaauthz.jar` from the [latest release](https://github.com/Zofyan/SupaAuthz/releases/latest) and load it via *Extensions > Installed > Add > Java*. Release jars are built by GitHub Actions from the tagged commit, compiled against montoya-api 2026.7, and target Java 17.

**From source:** `gradle build` (or `./gradlew build` if you add a wrapper) runs the tests and builds the jar; then load `build/libs/supaauthz.jar`. If your Burp is older and refuses the jar, set the `montoya-api` version in `build.gradle` to match your Burp and rebuild.

## Workflow

1. Proxy the target app through Burp.
2. Log in as user A and click around. Log in as user B (another browser or container) and click around.
3. Open the **SupaAuthz** tab. The banner says which project is being tested (`Testing: abcd.supabase.co`); check that it is the target. Both users show up under *Discovered identities*, keyed by the JWT `sub`. Rename them if you like ("tenant-a-admin"). Untick *Active* to leave one out, or right-click to remove one.
4. From then on, every Supabase data read (GET/HEAD on `/rest/v1/*`, `/rest/v1/rpc/*`, `/storage/v1/object*`, `/storage/v1/render/image/*`, plus storage `list`, which is a POST) that got a 2xx response is automatically sent again:
   - as every other active identity
   - as anonymous (the project's anon key, captured from the `apikey` header)
5. To test writes (POST/PATCH/DELETE), right-click a request (Proxy history or Repeater) and choose **SupaAuthz: test this request across identities**. This is your call each time on purpose; see *Safety*.

Requests whose original (owner) response was not 2xx are not auto-tested: an error baseline gives nothing useful to compare against. The right-click action still tests them if you want to.

Requests with a body over 1 MB (uploads) are not auto-tested either, also with *Auto-test mutations* on: replaying an upload once per identity is rarely what you want. They show in *Coverage* as *large request body, not auto-tested*; the right-click action has no limit.

### Projects and scope

A proxied browser talks to more Supabase projects than the one under test: any other site built on Supabase is `*.supabase.co` traffic too. SupaAuthz therefore keeps a list of project hosts and only acts on the **active** ones. Everything else is ignored: nothing is learned from it, nothing is replayed against it, and no token is ever sent to it.

A project becomes active by itself in these cases, so a normal engagement still needs no setup:

- a request to it is in Burp's **target scope**, or you added its host with *Add self-hosted host…*; or
- it is the **first** project a logged-in user is seen on, while no other project is active. "Seen" means proof in the app's own (Proxy) traffic: a login or refresh response that carries a session, or a request whose bearer the server verified and accepted. A request from Repeater, or a header alone, activates nothing.

Any further Supabase host is listed under **Projects…** as ignored until you tick it. A project you untick stays off. If the wrong project was picked (you had another Supabase-based site open before the target), untick it there and tick the right one. Once you have ticked or unticked anything yourself, a login alone no longer activates a project; only your own choice, Burp's scope or a host you added does.

A project is a host, or `host:port` when the port is not the default one, so two local projects on `127.0.0.1:54321` and `127.0.0.1:54421` are kept apart. *Add self-hosted host…* takes a host (any port), a `host:port` or a URL. The dedicated storage host of a hosted project (`<ref>.storage.supabase.co`) counts as `<ref>.supabase.co`.

Everything is kept per project: each project has its own anon key, and an identity is only replayed against, and refreshed against, the project it was first seen on. An identity never moves: if the same user id shows up on a second project (staging restored from production), that second session is ignored, so the first project's tokens cannot end up there. The **Project** column in the identities table shows where each identity belongs.

Tick **Only in Burp scope** to also leave every request that is not in the target scope untested, even on an active project. Session upkeep is not limited by it: logins and refreshes on an active project are still followed, and a browser refresh is still given the current refresh token (see *Tokens*), otherwise a narrow scope would get your test users logged out.

The right-click action follows the same rule. It is only offered for requests to an active project; on anything else the menu item is greyed out and says why. A misclick can therefore not send your users' tokens to another host. With more than 20 requests selected the menu shows one item (*test N requests across identities*) and does not inspect the selection first, so the menu opens at once; the same rule is then applied per request when you click, and what was skipped is logged with the reason. The mark items are only offered for selections of up to 20.

The active and switched-off projects and the self-hosted hosts are stored in the Burp project file.

### Edge Functions

Requests to `/functions/v1/<name>` are **never replayed automatically**, on any method: a function can do anything. They are recorded in *Coverage* as *seen, never tested*, so they are not forgotten. Test them with the right-click action. They deserve it: a function usually runs with the `service_role` key, so RLS does not apply and the checks in the function's own code are all the authorization there is.

### RPC calls

PostgREST functions (`/rest/v1/rpc/<fn>`) are almost always called with POST, so by default they fall under the write rule and are only tested via right-click. Tick **Auto-test RPC calls (POST)** to auto-replay them as well. Leave it off unless you know the functions are read-only or you're on a test environment: an RPC is arbitrary SQL and can insert, update, delete, send mail or call webhooks, and with the toggle on it runs once per identity plus once as anon for every call you make.

The auto-test gate is: a read (GET/HEAD or storage `list`), **or** RPC with the RPC toggle on, **or** *Auto-test mutations* on. Edge Functions are never auto-tested, whatever the toggles say.

### Supabase key formats

Both formats are recognised:

| | Legacy | New |
|---|---|---|
| Public key | `anon` JWT | `sb_publishable_...` |
| Privileged key | `service_role` JWT | `sb_secret_...` |

- The anon key is learned per project from the `apikey` header (a legacy anon JWT is also accepted from `Authorization`; an `sb_publishable_` key only from `apikey`) Keys are only learned from Proxy traffic, so a key you swap in by hand in Repeater changes nothing.
- Anon replay always sets `apikey` to the anon key. With a legacy JWT key it also sends `Authorization: Bearer <anon key>`, like supabase-js does. With an `sb_publishable_` key it removes the `Authorization` header, because that key is not a JWT and must not be sent as a bearer.
- User sessions are JWTs in both cases and are keyed by `sub` as before.

### Identities and roles

Each identity shows its email (or `user_metadata` name, or phone), its application role and where that role came from. The role is read from the JWT in this order:

1. `app_metadata.role` or `app_metadata.roles` (only the server can set these)
2. a top-level `user_role` claim (the usual Supabase custom access token hook convention)
3. `user_metadata.role`, shown as **user_metadata (user-editable!)**. Users can change this themselves with `auth.updateUser()`, so if the app makes access decisions on it, that is a finding by itself.

A JWT with several roles (`app_metadata.roles: ["admin","editor"]`) is shown as `admin,editor` and counts as each of them in the org/role rules. As the owner of data it counts at its highest ranked role. As the replayer it is only "higher" when even its lowest ranked role outranks the owner, because SupaAuthz cannot tell in which org it holds which role; otherwise the finding stays a finding (*same-org peer*). It is global if one of its roles is a global role.

If none is found, the Postgres role (`authenticated`) is shown. A `signInAnonymously()` session is a real user row without a login; it is listed as *anonymous sign-in*. Many apps keep roles in their own table (`profiles.role`, `user_roles`) and never put them in the JWT. In that case type the role into the *Role (editable)* column. Clearing the cell, or typing the detected role, removes your override.

The role comes from the token that is currently held (see below), so a promotion or demotion shows up after the next token refresh.

### Tokens: expiry and refresh

There's no token pasting and no refresh setup. Supabase access tokens expire (by default after an hour), but the `sub` stays the same, so the identity stays the same while its token is replaced.

**Only tokens the server accepted are learned.** A user token is taken from two places: an auth response that issues a session (`/auth/v1/token`, `/verify`, `/signup`), and the `Authorization` header of a **Proxy** request that the server answered with a 2xx or 3xx on an endpoint that verifies the JWT. Those endpoints are `/rest/v1/*`, the storage routes that are not public or signed, and the auth endpoints that act on the logged-in user (`/auth/v1/user`, `/logout`, `/factors`, `/reauthenticate`). Nothing is learned from request headers in **Repeater**, from a request that got an error, or from an endpoint that ignores the bearer (`/auth/v1/settings`, `/token`, `/signup`, public-bucket and signed URLs, Edge Functions). So a JWT you edit in Repeater or in an intercepted request (changed claims, `alg: none`, a far-away `exp`) is tested as you sent it, but never replaces that user's real token and never creates a phantom identity.

**Newest token wins by expiry.** A learned token only replaces the stored one when its `exp` is equal to or later than the stored `exp`. One exception: a stored token that the server rejected is replaced by any other token, so an identity always recovers once its real session shows up again. And if the server accepts a token it rejected earlier (clock skew between auth and PostgREST), the rejection is dropped. To drop an identity altogether, right-click it and choose *Remove*.

**Refresh tokens are captured** from the same auth responses, paired with their access token. A pair whose access token is older than the stored one is ignored.

**Expiry guard.** Before replaying as an identity, SupaAuthz checks whether its token expires within 30 seconds (local clock):

1. If *Auto-refresh expired tokens* is on and a usable refresh token was captured, SupaAuthz refreshes the session the way supabase-js does (`POST /auth/v1/token?grant_type=refresh_token` with the project's `apikey`, header `X-Client-Info: supaauthz`) and replays with the new token.
2. Otherwise the replay is **not sent** and a `SKIPPED` finding is recorded, for example:

   > Replay as User C (carol@example.com, role user) was skipped: token expired at 15:02; no refresh token was seen for this identity. Use the app as User C to get a fresh token, then use Reset tested-cache or the right-click action to retest.

   Before this guard existed, an expired token got a 401 and was marked `SECURE`: a false negative.

**Token rejected anyway** (clock skew, revoked session, rotated signing key): if a replay comes back `401`, or `400`/`403` from storage, and the body says the JWT expired or is invalid (`JWT expired`, PostgREST `PGRST301`/`PGRST303`, storage's `"exp" claim timestamp check failed` / `InvalidJWT`), SupaAuthz marks that token as rejected, refreshes once if it can and retries. If that is not possible or the new token is rejected too, the finding is `ERROR` with an explanation that the token was rejected. It is never `SECURE`. Later replays as that identity are skipped until a fresh token arrives, instead of producing a row of errors. `PGRST302` (anonymous requests disabled) is a real denial and is not treated as a rejection.

**Dead refresh tokens** are recognised and not retried: a refresh rejected by Supabase (`refresh_token_already_used`, `refresh_token_not_found`, session gone), a failed refresh by the browser, and a logout (`/auth/v1/logout`, except `scope=others`). Rate limits (429), 5xx and network errors are treated as temporary: retried after a minute.

**Keeping the browser's session alive.** Supabase rotates refresh tokens: each one can be used once. Using the parent of the active token again is tolerated (Supabase returns the active session), but a token two or more rotations old counts as reuse and Supabase revokes the whole session. So if SupaAuthz refreshes an idle user's session twice and that user's browser then refreshes with its stale token, the user would be logged out and SupaAuthz's copy would die with it. To prevent that, when a **Proxy** request refreshes with a token SupaAuthz already spent, SupaAuthz replaces it with the current refresh token (logged in *Extensions > Output*). The browser then simply continues the same session, and its new pair flows back into the identity.

The *Discovered identities* table shows, per identity:

- **Expires**: local time of `exp` and time left, `EXPIRED`, or `REJECTED` with the reason.
- **Last token update**: when the current token was adopted, how many tokens have been adopted for this identity (the first one counts), and where it was seen (`request header`, `auth response` or `SupaAuthz refresh`).
- **Refresh token**: `none seen`, `available` (source and time), `unusable` with the reason, or the last failed attempt; plus how often SupaAuthz refreshed the session itself.

A yellow banner lists active identities whose token has expired and that cannot be refreshed: replays as them are skipped until a fresh token is seen. Identities that will be refreshed automatically are listed on a separate line. The banner and expiry column update every 15 seconds.

## Verdicts

Rules, in order:

0. A replay whose **token was rejected** (see *Tokens: expiry and refresh*) = `ERROR`. A replay that was **not sent** because the identity's token had expired and could not be refreshed = `SKIPPED`.
1. **Only a 2xx replay can be a leak.**
2. Replay **4xx**, by what it means:
   - `401`, `403`, `404`, `406` = `SECURE`: the replay was denied. Exception: if the body is an HTML page, it is a WAF or CDN block in front of Supabase and not an answer from the access check = `ERROR`.
   - `400` = `SECURE` only when the body is a denial: storage *Object not found* / `statusCode 403`, Postgres `42501`, a *row-level security* message, or an RPC exception (`P0001`) worded as a refusal (*denied*, *not allowed*, *unauthorized*, *forbidden*, *permission*, *not found*, *access*). Any other `400` = `REVIEW`, including an RPC exception that is a business rule (*insufficient funds*): that may fire before, or instead of, an ownership check.
   - `409`, `416`, `422` = `REVIEW`. A conflict means the write got past RLS as far as a constraint.
   - `429` and every other 4xx (`405`, `408`, `413`, …) = `ERROR`. A rate limit says nothing about access control and must not turn a row green.
   - `401`/`403` with *Invalid API key* or *No API key found* = `ERROR`: the project key was refused, not the identity.
3. Replay **5xx** = `ERROR`. The replay broke; that says nothing about authorization either way.
4. Replay **1xx/3xx** = `REVIEW`. Not a leak by itself, but worth a look.
5. Replay **2xx**:
   - **Storage object content** (`/storage/v1/object/...`, except the JSON endpoints `list/` and `sign/`) is compared **byte for byte** with the owner's response. Identical and non-empty = leak. Anything else, including a 2xx with no body (e.g. HEAD), = `REVIEW`.
   - **Everything else** is treated as JSON. Empty body (`[]`, `{}`, `null`, nothing) on GET/HEAD = `SECURE` (RLS filtered every row). Empty body on a write or RPC = `REVIEW`, because PostgREST returns `204` whether 0 or N rows were touched. Identical to a 2xx owner response (whitespace-insensitive), non-empty = leak. Different non-empty data is compared **row by row** when both bodies are rows (see below), and is `REVIEW` otherwise.
   - **Rows.** A JSON array of objects (or one object) is a set of rows. Rows are matched on their `id` column when every row has a unique one, and on their whole content otherwise.
     - One of the owner's rows came back unchanged = leak, however many other rows surround it. This is the partial leak that comparing whole bodies cannot see.
     - Exception: when every row both of them got carries the replayer's own user id in some column (a message addressed to the replayer, a membership row), it is `REVIEW`. Such rows are usually shared with the replayer on purpose. This also applies to identical responses, and never to anonymous.
     - Same `id`, other content = `REVIEW`: the row is visible with other columns, values or embedded rows, or the `id` is not a row id (an RPC result keyed by category).
     - None of the owner's rows, matched by `id`, on a **table** read by a logged-in user = `SECURE`. This only counts when the response is everything the query returns for the replayer: no `offset`, fewer rows than the `limit`/`Range`, fewer than 1000 rows (Supabase's default row cap), and no `Content-Range` total above the number of rows. A full page is `REVIEW`, because the owner's rows may be further down. It is also `REVIEW` when a replay row equals an owner row in everything but the `id` (the `id` is an alias or generated, and does not identify the row). RPC results and storage listings never get this `SECURE`: their `id` need not be a row id.
     - None of the owner's rows otherwise = `REVIEW`: without an `id` one changing column hides a match, anonymous has no rows of its own, and on a write the rows are what the replayer changed.
   - **HEAD count queries** (`select('*', { count: 'exact', head: true })`) have no body; the answer is the total in `Content-Range`, so that is compared. Total `0` = `SECURE`. No total to read = `REVIEW`. Anonymous with the same non-zero total as the owner = `CRITICAL` (anon has no rows of its own). A logged-in user with a non-zero total = `REVIEW`: an equal count may just be that user's own rows, and a count cannot show whose rows were counted. This only holds for `Prefer: count=exact`; a `planned` or `estimated` count comes from the query planner, which does not apply RLS, so it is always `REVIEW`.
6. A leak is `CRITICAL` when the replay was anonymous and `VULNERABLE` when it was another logged-in user.
7. **Signed and public URLs.** The same content on a signed URL (`/object/sign/…?token=…`) is recorded as `INFO`, not as a leak: the token in the URL is the access grant, so it says nothing about RLS. A public-bucket URL (`/object/public/…`) keeps its verdict, because a public bucket holding private files is a finding; the explanation says that it is a public-bucket URL, and you mark the bucket as intended public if it is meant to be.

| Verdict | Meaning |
|---|---|
| `CRITICAL` | Anonymous got the owner's response, or at least one of the owner's rows. Typically the table has no RLS. |
| `VULNERABLE` | Another logged-in user got the owner's response, or at least one of the owner's rows. Also: a tampered query returned rows of other users (see *Tampering the app's own query*). |
| `REVIEW` | Data that could not be told apart by row, a 1xx/3xx, or an ambiguous 2xx (empty write/RPC result, storage HEAD). Check by eye. |
| `SECURE` | A denial (401, 403, 404, 406, or a 400 that says so), a 2xx read with an empty body, an exact count of 0, or a read that returned only the replayer's own rows. |
| `ERROR` | The replay failed, got no response, got a 5xx, was rate limited (429), got another inconclusive 4xx or an HTML block page, or its token or API key was rejected (`JWT expired`, `PGRST301`/`PGRST303`, storage `exp` claim check, `Invalid API key`). Nothing can be concluded. |
| `EXPECTED` | A `VULNERABLE` replay that your org/role rules allow (global identity, higher role in the same org, or a table marked shared within org). The original verdict is kept and comes back if you change the rules. |
| `INFO` | A `CRITICAL`/`VULNERABLE` read on a resource you marked as intended public (see below); the original verdict is kept and comes back if you unmark it. Also: the same content on a signed URL, where the token in the URL grants the access. |
| `SKIPPED` | Not sent: the identity's token had expired (or was rejected) and could not be refreshed. Use the app as that user, then retest. |

### Intended public resources

Reference data (countries, categories, published posts), public storage buckets and read-only RPCs are often meant to be readable by everyone. They show up as `CRITICAL`/`VULNERABLE` on every page load and bury the real findings. Mark them as intended public:

- Right-click a finding in the SupaAuthz tab, or a request in Proxy history / Repeater, and choose **Mark table countries as intended public** (or the RPC or bucket of that request). Selecting several rows marks each resource once.
- Existing `CRITICAL`/`VULNERABLE` rows for that resource change to `INFO`, with an explanation that starts *Marked as intended public (table countries), originally CRITICAL.* So do `REVIEW` rows where the replay got data (2xx): on a table everyone may read, "different rows, check by hand" is noise too.
- New rows of those kinds are suppressed: still replayed and kept, but hidden. `SECURE`, `ERROR`, `SKIPPED` and other `REVIEW` rows still show.
- Nothing changes on a row that is not one of those. In particular a row for a **write** offers the menu item (it marks the table for its reads) but stays as it is.
- **Public resources (n), m suppressed…** lists what is marked, with counts, and lets you unmark. Unmarking (also via right-click) restores the original verdicts and shows the hidden rows again.

What counts as a resource: the PostgREST table or view (`/rest/v1/<table>`), the RPC function (`/rest/v1/rpc/<fn>`) or the storage bucket (all `/storage/v1/object/...` and `/storage/v1/render/image/...` forms). A non-public schema selected with `Accept-Profile` / `Content-Profile` is part of the key (`api.countries`), so the same name in another schema is not covered.

Only **reads (GET/HEAD) and RPC calls** are downgraded. A table can be meant to be publicly readable, but a write (POST/PATCH/DELETE, storage upload) that works as another user or anon is never turned into `INFO`, even on a marked table. Note the flip side for RPCs: marking an RPC covers every call to that function, with any arguments.

Marks are stored in the Burp project file (extension data), so they survive a restart of the same project and do not leak into another client's project. In a temporary project they last until Burp closes.

### Orgs, teams and roles

Many apps have several orgs (or teams), each with roles such as employee and admin, plus global admins. Out of the box every user-to-user leak is `VULNERABLE`, including an admin reading their own employees' data. Tell SupaAuthz the rules and it sorts those out.

**Set up** in Burp's *Settings* window, under the SupaAuthz panel (the *Org & roles…* button in the tab opens it). Press Enter or leave a field to apply it. The rules are stored in the Burp project, like before:

- **Role ranking within an org**, low to high: `employee < manager < admin`. Roles are the ones in the identities table's *Role* column (detected from the JWT or typed by you), case-insensitive.
- **Global roles**: `global_admin, superadmin`. Identities with these roles may access everything. You can also tick *Global* per identity.
- **Org from JWT claim path** (optional): `app_metadata.org_id`, or a claim holding an array of orgs. Most Lovable apps keep membership in a table (`memberships`, `team_members`), not in the JWT. Then type the org per identity.

In the identities table, **Org (editable)** shows the manual org, or the claim value marked `(claim)`. Typing an org overrides the claim; clearing it falls back to the claim. Several orgs are comma separated (a user in two orgs shares an org with members of both). **Global** is a checkbox (read-only when it comes from a global role).

**Rules** for a `VULNERABLE` replay, where identity B got owner A's data:

| Situation | Shown as |
|---|---|
| B is global | `EXPECTED` (global) |
| A is global, B is not | `VULNERABLE`, *global → regular* |
| A and B in different orgs | `VULNERABLE`, *cross-tenant (Acme → Beta)* |
| Same org, B ranks above A | `EXPECTED` (higher role in org Acme) |
| Same org, B ranks below A | `VULNERABLE`, *privilege escalation (admin → employee)* |
| Same org, same role, table marked *shared within org* | `EXPECTED` (shared within org) |
| Same org, same role, otherwise | `VULNERABLE`, *same-org peer (employee)* |
| One of them has no org | `VULNERABLE`, *org unknown* |
| Different roles, one not in the ranking, table marked *shared within org* | `EXPECTED` (shared within org) |
| Different roles, one not in the ranking, otherwise | `VULNERABLE`, *role not ranked* |

The label replaces the *Comparison* column and starts the explanation. Identities without any org count as one tenant, so a single-tenant app with only `user < admin` works without typing orgs.

**Shared within org**: right-click a finding (or a request in Proxy history / Repeater) and choose *Mark table projects as shared within org* when same-org peers may read each other's rows there (shared projects), but not elsewhere (salaries, private notes). Like intended-public marking, this only applies to reads and RPC calls: a peer's write that succeeds is never `EXPECTED`. It works without any other rule set up: with no orgs typed, all identities count as one tenant. It only changes `VULNERABLE` rows between two known identities; anonymous replays, `REVIEW` rows and tamper rows are not affected. Remove marks in the SupaAuthz settings panel (*Org & roles…*) or by right-clicking again.

Rules, per-identity orgs and Global flags (stored by JWT `sub`, so they apply again when the identity reappears), and shared tables are saved in the Burp project. All of it is applied at display time: changing a rule, an org or a role re-evaluates every finding. Intended public wins over the org rules: a marked table shows `INFO`.

**What the rules cannot tell you.** SupaAuthz compares responses; it does not know which rows belong to whom. An admin's response often contains org-wide rows that employees may legitimately see, so *privilege escalation* on an admin baseline still needs a look at the data. Likewise *cross-tenant* is the strongest signal SupaAuthz gives, but confirm the rows really belong to the other org. A user who is admin in one org and employee in another has one role here: create separate test users per org if that matters.

### Reading a finding

Every finding records who was compared, as a snapshot taken when it was made:

- **Comparison**: `Anon`, `Same role (user)` or `Cross-role (admin → user)`. Same role usually means a horizontal issue (user to user). Cross-role means the roles differ. The tool doesn't know which role ranks higher, so it doesn't call anything vertical.
- **Roles**: `Admin A [admin] → User C [user]`.
- **Owner / Replayed as**: label, email or name, and role.
- **Explanation**: one sentence, also shown above the request/response editors when you select a row, and as a tooltip on any cell. For example:

  > Original GET /rest/v1/invoices?id=eq.42 was sent as Admin A (alice@example.com, role admin) and got 200, 1 row; replayed as User C (carol@example.com, role user), it got the same data (200, 1 row).

**Why look at the body and not just the status code:** when RLS filters out every row, PostgREST answers `200 OK` with `[]`. A tool that only compares status codes counts that as "allowed", which is wrong.

A red banner shows if a privileged key ever appears in client traffic: a legacy `service_role` JWT or a new `sb_secret_` key, in either the `apikey` or `Authorization` header. Both bypass RLS completely, so it's a finding by itself.

## Coverage

The **Coverage** tab (next to *Findings*) answers "what have I not tested yet?". On a Lovable app most of the time goes into finding the screens that load a table as each user, and this is where you see which ones are left.

### The grid

One row per resource (table, RPC, bucket), or per endpoint pattern with *Group by endpoint pattern*. One column per identity plus *Anon*. Each cell shows the **worst verdict** of all replays **as** that identity on that row, with counts: `VULNERABLE (1 of 7)` means seven replays, one of them a leak. Hover for the breakdown; double-click a cell to open *Findings* filtered to exactly those rows (*Show all findings* clears the filter).

| Cell | Meaning |
|---|---|
| a verdict | Replays as this identity happened; worst one shown. Same colours and same rules as the findings (intended public and org/role rules applied). |
| `browsed only` | This identity sent requests here itself, but nothing was replayed as it (it was the only one who browsed it, or the replays are still missing). |
| `untested` | Never replayed as this identity, and it never browsed here either. |

*Browsed by* lists who sent requests to the row; *no session* means requests made without login, *unknown session* a bearer that is not a known user.

An **endpoint pattern** is the method plus the URL with filter values stripped, so `?id=eq.42` and `?id=eq.99` are one pattern:

- `GET invoices?id=eq.*&select=*,customer(*)`: filter values become `*`, the operator stays (`eq`, `in`, `is`, `not.in`, `fts(english)`); `or`/`and` groups keep their structure; parameters are sorted.
- `select`, `columns` and `on_conflict` keep their value: a different `select` (embedding a related table) is a different read.
- `limit`, `offset`, `order` and plain RPC GET arguments become `*`.
- `POST rpc/get_invoice {invoice_id}`: RPC POST bodies are reduced to their argument names.
- `GET object/avatars/*`: storage paths are cut after the bucket (`object/public/avatars/*`, `object/sign/avatars/*` stay apart).
- A non-public schema is prefixed: `api.countries`.

Resource mode is the overview; pattern mode is what you want when a list query was tested but the detail-by-ID query was not (the stronger test, see below).

### Gaps

The list under the grid has one line per thing that was seen but not tested by some identity, with a next step:

| Gap | When | Next step |
|---|---|---|
| **Seen, never tested** | Requests were seen, but none was replayed. The reason is recorded: owner got a 403 (no baseline), a write (not auto-tested), an RPC POST with *Auto-test RPC* off, an Edge Function (never auto-tested), *Auto-test* off, only requested without login, or a bearer that is not a known user. | Depends on the reason: right-click a write or an Edge Function call, enable RPC auto-test for read-only functions, browse as a user who may see it, or mark a login-free table as intended public. |
| **Not browsed as X** | X never sent a request to this row, so X's own rows were never used as a baseline for the others. | Use the app as X where it loads the listed pattern. Only clicking fixes this. |
| **Never replayed as X** | Others browsed here, but nothing was sent with X's token (X was inactive, its token was expired, or X logged in later). | *Replay reads for gaps*. |
| **Only SKIPPED/ERROR as X** | Every replay as X was skipped or failed, so nothing was concluded. | Use the app as X for a fresh token, then *Replay reads for gaps*. |

**Priority.** *Not browsed as X* is **high** when another identity with the same role did browse it (a peer did and X did not: the classic horizontal gap), and **low** when nobody with X's role did (an admin-only table that a user never loads is often expected). Login-free resources and unknown sessions are low too. *High priority only* hides the rest; *Gaps for* narrows the list to the identity you are logged in as right now.

Inactive identities get a column but no gaps. Anon gets no gaps while *Anon test* is off or the anon key has not been seen. Resources marked intended public get no per-identity gaps as long as only reads (or RPC calls) were seen on them.

**Replay reads for gaps** sends the recorded owner requests behind the listed gaps again, as only the identities (and anon) that are missing. It is limited to **reads** (GET/HEAD and storage `list`): writes and RPC calls are never replayed from here, use the right-click action for those. At most one request per pattern and owner is used, 25 per gap, and you confirm the total first. The recorded owner response is the baseline, so if the data changed since then a real leak may show as `REVIEW`.

### Tampering the app's own query

The app's query is not access control. If `?user_id=eq.<me>` is all that keeps other users' rows out of a response, RLS is missing or too wide, and a replay as another identity only shows that for the identities SupaAuthz knows. So each table read (`GET /rest/v1/<table>`) is also sent again **as the same user**, with the query loosened. These rows show `same user, …` in the *Replayed as* column and `Tamper: …` as comparison.

- **No filters.** Every filter is removed (`col=op.value`, `and`/`or` groups, filters on embedded tables); `select` and `order` stay, `offset`, `Range` and `Prefer` go, and the result is capped at 100 rows.
  - No rows beyond the ones the app's query returned = `SECURE`.
  - Extra rows that belong to other users = `VULNERABLE`. A row belongs to a user through a *user column*: the column of a removed `col=eq.<own user id>` filter, or a column that holds this user's id in every row the app's query returned. Without such a column, a row counts as someone else's when it names another known identity's user id and not this user's.
  - A row that names this user in any column (a message they sent, while the app asked for the ones they received) is never counted as someone else's.
  - Extra rows that are all the user's own = `SECURE`. Extra rows that cannot be attributed = `REVIEW`.
  - A full page (as many rows as the limit) without a provably foreign row = `REVIEW`: other users' rows may come after it. The app's own `limit` is kept when it is below 100.
- **`select=*`.** The column list is widened to `*` (embedded tables stay as they were). Columns the app does not ask for are listed: `REVIEW` when a name looks sensitive (`password`, `token`, `secret`, `hash`, `email`, `phone`, `stripe`, …), else `INFO`. RLS hides rows, not columns.

Limits:

- `VULNERABLE` here means *this user can read other users' rows through the API*. The tool cannot know whether that is intended (a feed, colleagues in one organisation). The org/role rules do not apply, because the other users are not known identities; mark the table as intended public if it is meant to be readable.
- Only the first 100 rows are looked at, and limits on embedded tables are left as the app sent them.
- It runs once per endpoint pattern and user, not per URL, and never on writes, RPC calls, storage or Edge Functions, and never as an identity you unticked. Turn it off with *Tamper own queries*; the right-click action runs it only while that is on.
- Tamper rows have no column in the *Coverage* grid; they do count for a row's worst verdict.

The requests and responses of a finding are kept in Burp's temp files, not in memory, so a long session with large responses does not use up the heap. Burp removes those files when it closes.

*Clear findings* also clears the traffic recorded for this tab. The grid counts findings in the *Findings* list, so once the findings limit (5000) is reached newer results are not counted; the summary line says so, and a line is written to *Extensions > Output*. Replays are still sent after that, so clear the findings when you see it.

## Known false positives and negatives

- **Tables meant to be public** (reference data, published posts) will show as `VULNERABLE`/`CRITICAL`. That's expected; decide per table whether it's intended and mark it (see *Intended public resources*). Marking is per table: if only some rows or columns are meant to be public, don't mark it, and triage the rows by hand instead.
- **Shared rows.** One row that both users may see (a shared project, a public post) makes the replay `VULNERABLE`, because it is one of the owner's rows, unless the row carries the replayer's user id (then `REVIEW`). In collaboration apps expect many of these. Use the org/role rules or mark the table intended public.
- **Rows that name the replayer** are `REVIEW`, not a leak. A real leak of such a row (a draft that mentions B but is not yet shared with B) is therefore not flagged red.
- **Large responses.** Bodies over 2 MB or 5000 rows are not compared row by row; they fall back to whole-body comparison (`REVIEW` when different).
- **Unfiltered list queries** (`?select=*` with no `eq.` filter) return each user's *own* rows. With an `id` column that is now `SECURE`; it proves that B does not get A's rows from that query, not that B cannot reach them. The stronger test is still a request that targets the owner's row by ID (`?id=eq.<A's id>`) sent again as B. Browse to A's detail pages to produce those. *Coverage* grouped by endpoint pattern shows which detail queries are still missing per identity.
- **The 1000-row assumption.** "Fewer than 1000 rows means the replayer got everything" relies on Supabase's default *Max rows*. A project that lowered it below the number of rows a user has can turn a `REVIEW` into a wrong `SECURE` on an unfiltered list.
- **Volatile fields** (timestamps, `now()`, counters) make identical rows look different. With an `id` column that is `REVIEW` (same id, other content); without one, the rows do not match at all, which is also `REVIEW`. Storage content is byte for byte.
- **Dedup:** each (method, URL including query, SHA-256 of the request body, owner) is tested once. Use *Reset tested-cache* after you change something (for example after the client deploys a fix). After a `SKIPPED` row, once that user has a fresh token, use *Replay reads for gaps* in *Coverage* (or *Reset tested-cache*): the skipped pair is not retried by itself.

## Known limitations

- **Cookie / SSR sessions are not supported.** Identities are only learned from the `Authorization: Bearer` header and `/auth/v1/token` responses. Apps that keep the Supabase session in cookies (`@supabase/ssr`, Next.js server components, `sb-<ref>-auth-token` cookies, often base64- or chunk-encoded) and query Supabase from their own server never show the user JWT to Burp in a form the extension reads. Those requests are not tied to an identity and are not auto-tested. Workaround: test the browser-side Supabase calls if there are any, or copy the request into Repeater with a bearer header and use the right-click action.
- **No refresh token for some logins.** Magic-link and OAuth logins using the implicit flow hand the session to the browser in the URL fragment, which never reaches Burp. Those identities have no refresh token until the browser does its first refresh (which goes through `/auth/v1/token` and is captured). Password, OTP-verify and PKCE logins are captured straight away.
- **Browsers outside Burp.** The session sync above only works for refreshes that go through the Proxy. If a user's browser bypasses Burp, SupaAuthz refreshing that session twice will get it revoked (the user is logged out). Turn off *Auto-refresh expired tokens* if that matters.
- **One project per user id.** An identity belongs to the project it was first seen on. If two active projects share user ids (staging restored from production), the same user is only tested on the first one; use separate test users, or test the projects in separate Burp projects.
- **Org names from a JWT claim are taken whole.** `"Acme, Inc"` is one org. Only orgs you type in yourself are split on commas.
- **Edge Functions are manual only.** They are listed in *Coverage* but never replayed automatically; see *Edge Functions*.
- **Identities whose requests all fail are not discovered.** A user token is only learned from a Proxy request that got a 2xx/3xx (or from a login). That is deliberate, see *Tokens*; a user who can load nothing at all will not show up until they log in through Burp.
- **Local clock.** The expiry guard uses the local clock with a 30 second margin. Larger skew is caught by the rejection check, not prevented.
- **GraphQL is not covered.** `/graphql/v1` (pg_graphql) is not treated as a data request, so it is neither auto-tested nor available through the RLS verdict logic. Test it by hand.
- Realtime (websocket) channel authorization is not covered.

## Safety

- Automatic testing is **read-only** by default: GET/HEAD, plus storage `list` (a POST that only reads). The tamper checks are GETs as the user who sent the original, capped at 100 rows. Sending writes again as another identity changes client data. *Auto-test mutations* exists but is labelled as dangerous; prefer the right-click action. *Auto-test RPC calls (POST)* is off by default for the same reason.
- Only Proxy and Repeater traffic is acted on. The extension's own replays are ignored, so there are no loops.
- Only **active projects** are acted on (see *Projects and scope*). Tokens, refresh tokens and the anon key are only ever sent to the project they were seen on, also by the right-click action.
- With *Auto-refresh expired tokens* on (default), SupaAuthz sends refresh requests to `/auth/v1/token` for sessions you captured, and rewrites one thing in your traffic: a Proxy refresh request carrying a refresh token SupaAuthz already spent gets the current one instead. Nothing else is modified.
- Hosts: `*.supabase.co`, plus any self-hosted host you add with *Add self-hosted host…*; of those, only the active projects. *Only in Burp scope* narrows it further to Burp's target scope.

## Development

`gradle build` compiles against the Montoya API and runs the unit tests (JUnit 4) in `src/test`. They cover the verdict rules, the row comparison and query tampering, token learning, project pinning, endpoint patterns, the org/role rules and the JSON/JWT helpers, using small fakes of the Montoya interfaces, so no Burp is needed. The same build runs in GitHub Actions on every push (`.github/workflows/build.yml`) and uploads the jar as an artifact.

**Releases.** The version is set in `build.gradle`. A tag `v<version>` that matches it, pushed from git or made by publishing a release on github.com, runs `.github/workflows/release.yml`, which builds, tests and attaches `supaauthz.jar` and its SHA-256 to the GitHub release. No jar is kept in the repository.

`EngineFlowTest` drives the real engine through the HTTP handler and captures everything it sends, so the rules about which project is acted on, which tokens are learned and where tokens go are tested end to end. What the tests cannot cover is real Burp and real Supabase behaviour: the UI, and whether the servers answer the way the rules assume.

## Not covered yet (ideas)

- More PostgREST-specific tampering: `select=*,related_table(*)` embedding to reach tables through relations, `Prefer: count=exact` row counts as a cheaper oracle, tampering as anonymous.
- Diffs that ignore volatile JSON fields.
- Realtime (websocket) channel authorization.
- Cookie / SSR session support (see *Known limitations*).
- GraphQL (`/graphql/v1`).
- Exporting findings (CSV/JSON) for the report.
- Auto-testing Edge Functions that are known to be read-only.
- Re-fetching the owner's response when the browser got a `304` (cached storage objects have no baseline now).
- Throttling replays.

## Contact

Bugs and feature requests: [GitHub issues](https://github.com/Zofyan/SupaAuthz/issues). Want a Lovable or Supabase app tested by hand: [re-sync.nl](https://re-sync.nl).

## License

Copyright 2026 Resync. Licensed under the [Apache License 2.0](LICENSE): open source and free to use for anything, including commercial work and paid security assessments.

The one condition is credit: copies and modified versions must keep the `LICENSE` and `NOTICE` files, which name Resync.
