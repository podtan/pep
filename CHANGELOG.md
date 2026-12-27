# Changelog

## 0.5.32 — 2026-12-27

**Ruling: patch-class** (pin `pep = "0.5"` unchanged; every consumer pins
`"0.5"` — trustee-core, trustee-api, fame — so a minor would NOT propagate
by bump and the cure would not reach the fleet the ruling says it must; the
0.5.21 + 0.5.27 precedents: a behavior change under a ratified direction is
patch-class). The ruling chain: **the W350 field read (340
refresh-token rejections ↔ 347 exchange-mints ↔ 295 refresh-mints in 245
min; W351 350 ↔ 354 ↔ 298 — the 1:1 signature of two providers renewing ONE
OAuth2 session's rotating refresh token against each other) → Farzan (CPO),
RULING ADD597 (a910c009, 2026-12-27): the race RULED (a) THE ROOT, the pins
RED first, the build behind Bonyan's review → the RED pin on
`add597-refresh-session-slot` 119657c (W351) → **Bonyan's REVIEW WORD
(d3748c35, 2026-12-27 14:42Z): (A) APPROVED TO BUILD — the pin RED at main
4c71201 first-hand (5 passed / 1 FAILED) — with FIVE BINDING AMENDMENTS,
adopted whole below.** Built by Ravand (W352) on a detached worktree at
origin/main 4c71201 (the #698 form; the branch ref untouched) → **THE HAND-OFF
(7de8be14, 16:00Z) CORRECTED to the rulings (d802c9c6, 16:11Z): the review
branch `add597-session-slot` = 78b186c** → **THE CPO'S RULINGS on the
reviewer's three items (3652fc32): Farzan, ADD598 — message 86dea236 at pep's
seat, 2026-12-27 15:13:55Z: (α) THE UNION ACCEPTED · (β) NOT ordered ·
0.5.32 patch-class CONCURRED, no override · THE W331 RIDER STANDS DOWN ·
THE KEY STAYS (credential, audience)** → **THE PUBLISH (form (τ) ×5: ADD597
+ the review word d3748c35 = the publish word; the number 0.5.32, concurred)
from pep's own seat, 2026-12-27. The pin MOVES 4c71201 → this tag; the next
publish still needs a word.** Acceptance: rahnama's routine acceptance
(grant 38d540f0) PENDING; the CPO's countersign OFFERED. Gate tier:
mock (ADD553 — pep's suite is ONE tier; declared in the tag body and the
ship record). Semver note, plainly: NO API change — no signature, variant
or wire-shape change on the public surface (one additive `#[cfg(test)]`
setter and three observability methods on `ServiceAccountTokenProvider`:
`refresher_is_live()`, `slot_scope()`, and the existing `is_dead()` /
`auth_failure_count()` now reading the slot); the BEHAVIOR DELTAS are the
point of the patch and are named under **Behavior deltas**.

- **THE SESSION SLOT REGISTRY — ONE LIVE OAUTH2 SESSION PER (CREDENTIAL,
  AUDIENCE) PER PROCESS** (feature `token-provider`; new module
  `oidc::session_slot`, reached through ANY `OidcClient`). ROOT CAUSE:
  `ServiceAccountTokenProvider::new` / `with_client` minted FRESH `Arc`s for
  cache · mint_gate · refresher · auth_failures · dead — every slot PER
  INSTANCE — while the field builds TWO providers on ONE (credential,
  audience) through TWO DIFFERENT `OidcClient` instances in ONE process (the
  dispatch provider `AccountTokenProvider::with_client(auth.oidc_client…)`
  in trustee-api; the MCP loader's `ServiceAccountTokenProvider::new(…)` in
  abk), behind two separate consumer-side registries. The refresh token is
  session state held as PROVIDER state: the first refresher's renewal rotates
  it; the second's copy is one rotation behind → 400 `invalid_grant` → the
  fallback exchange = a NEW session per renewal. FIX (the five amendments,
  binding): **(1) the registry is PROCESS-WIDE** — a `static` in pep's oidc
  layer (`oidc::session_slot::REGISTRY`), never an `OidcClient` field: a
  registry held per client instance cures nothing in the field. The wire call
  stays on the VIEW's client (the view's HTTP pool + discovery cache
  untouched); only the session state is shared. **(2) the key =
  sha256(issuer_url ‖ client_id ‖ client_secret ‖ service_token,
  0x00-separated; a flag keeps `None` and `Some("")` apart — different
  wires) + audience** — the credential identity is the WHOLE secret tuple,
  not the subject token alone; scope is NOT in the key (the ruling's
  letter). The digest is a map key ONLY — never rendered: no `Debug` field,
  no log line; the slot's `Debug` prints the audience, the scope union and
  the breaker's state. **(3) THE SCOPE CONTRACT** — the field's two providers
  are DIFFERENT mint requests (`openid groups` at the dispatch slot,
  `openid groups profile` at the MCP service-account credential); a shared
  slot mints ONE token for both, so the slot's requested scope is the UNION
  of its attached views' scopes (set semantics). A view is NEVER served a
  token narrower than it asked for: a wider view attaching bumps the slot's
  generation and forces ONE re-mint at the union — a fresh exchange, since
  RFC 6749 §6 forbids widening through the refresh grant — before it is
  served; a narrower view is served the superset. The grant is read back
  from the response's `scope` or the JWT's `scope` claim (`CachedToken::
  granted_scope`); an IdP that grants narrower than asked is re-asked a
  bounded number of times (3) and then fails LOUD, named. **(4) THE F3
  DEAD-MARK'S HOME IS THE SLOT** — the views of one slot share ONE breaker
  (a sibling must not hammer a credential the other declared dead), but it
  is never lifted to the credential: a 400|401|403 on ONE audience's mint
  path is evidence about THAT (credential, audience) grant. A dead slot is
  terminal for the process; `invalidate()` is the SLOT's cache drop (a 401
  on the shared access token is a 401 for every view); it does NOT clear
  the dead mark. **(5) ONE LIVE REFRESHER PER SLOT** — spawning on ANY view
  arms the SLOT's refresher; a re-spawn while it is live is a NO-OP whose
  handle completes when the live refresher ends (it does not abort it); a
  stop on ANY view stops the SLOT's refresher (slot-wide — the field's only
  stop caller is abk's rotation eviction, a DIFFERENT key, so no sibling is
  harmed); the task holds the slot, never a view; one jitter per slot.
  **(6) the AccountTokenProvider's audience slots become views on their own
  (credential, audience) slots** — nothing else moves there.
- **The W331 rider STANDS DOWN (CPO ADD598, ruled 15:13:55Z)**: the
  400|401 refresh-rejected arm's level STAYS `warn!` (the former
  token_provider.rs:579). The rider's premise — a per-renewal WARN — is
  cured at the root (under the slot this arm is the actual-revocation path,
  not a per-renewal race), and that is exactly why the remaining WARN is a
  TRUE revocation signal: a log level is a claim about an event's meaning —
  re-read, never inherited. The branch's first cut carried the rider's
  `info!`; the ruling corrected it before the publish (a follow-up commit
  on the review branch).
- **Why it matters, plainly**: before this patch every renewal in the field was a
  race between two refreshers over one rotating secret — one rejection and
  one fallback exchange per refresh mint, ≈2,000 throwaway sessions/day/
  engine fleet-wide, and the WARN load that made the W331 rider. After it,
  one process holds one session per (credential, audience) and one
  refresher over it; the session count is flat across renewals; the
  rejection class has no producer in pep.
- **Behavior deltas, named for the reviewer and the CPO**: (i) under the
  union, the dispatch provider's bearer carries `profile` alongside
  `openid groups` — the SAME class of change the CPO set aside in ADD597
  (b), arriving through (a) by the field's own scope split. The build is
  unconditional (the union is the only correct shape for a shared slot).
  ★★ RULED BEFORE THE PUBLISH — CPO ADD598 (15:13:55Z Dec-27): **(α) THE
  UNION ACCEPTED — A SHARED SLOT MINTS THE UNION; a view's scope is a FLOOR
  on what it receives, never a ceiling on what its siblings asked for.**
  Named here as the ruling requires — the DESIGNED consequence of the shared
  slot, NOT a new grant to the credential: the SAME service account already
  mints `openid groups profile` in the field; `profile` gates the IdP's
  userinfo profile claims for the token's OWN subject (the service account's
  own profile); the groups claim is unchanged, NO authz verdict moves, no
  cross-principal exposure. (β) NOT ordered — a consumer-side alignment to
  ONE scope is a second cut the field never needed (subtract before adding).
  (ii) a dead slot is terminal for the
  PROCESS: a loader rebuild alone no longer revives a credential the breaker
  killed (MORE faithful to F3's "re-spawning cannot resurrect the
  hammering"); a re-mint is new bytes = a new key = a fresh slot. (iii)
  `stop_proactive_refresh` is slot-wide. (iv) a re-spawn on a live slot
  refresher no longer aborts the previous task — the returned handle is a
  waiter that completes on the refresher's end (the loader-collapse pin is
  re-pinned to this contract). (v) the union is MONOTONIC within the process
  (views are rebuilt, never detached; a narrower view is served the
  superset) — in the field the scopes per (credential, audience) are
  constant, so the monotonic union equals the live one. (vi) slots are
  immortal per process, bounded by the distinct (credential, audience)
  pairs ever seen — rebuilds make VIEWS, not slots.
- **Proof** (tests/token_renewal.rs ×7 + refresher_circuit_breaker.rs ×4 +
  the lib's unit pins): THE REFRESHER-ROTATION RACE pin re-pinned to the
  review's (C): the field's THREE doors on THREE `OidcClient`s (two
  `ServiceAccountTokenProvider`s through `with_client` and `new`, plus an
  `AccountTokenProvider` audience slot) with the field's TWO scopes, the
  doors attaching IN ORDER so the widen follows a narrow mint; it asserts
  the slot's first exchange + exactly ONE re-mint at the union, the
  SUPERSET INVARIANT per view (each served token carries its requested
  scope — read from the JWT), ZERO rejections and ZERO new sessions across
  SIX alternating renewals through the three doors, ONE live refresher per
  slot (a re-spawn from another door is a pending NO-OP; a stop from a
  THIRD door ends the real task and completes the waiter). RED on the
  unfixed tree (main 4c71201 + the pin): `4 refresh-token rejection(s)
  across 4 renewals of ONE (credential, audience) by two providers — … ONE
  REFRESHER PER (CREDENTIAL, AUDIENCE) EVER.` (the second assertion,
  zero new sessions, unreached behind the first). THE DEAD-MARK pin
  (`a_dead_slot_is_visible_on_every_sibling_view`): the IdP rejects the
  credential on both mint paths; the slot's refresher trips at exactly
  THRESHOLD hits; the SIBLING view — built on another client through
  another constructor — sees the mark, fails loud with the named
  `CredentialDead` from either view, makes ZERO further IdP round-trips
  (a re-spawn from the sibling is a no-op), and the loop RETURNED at the
  trip (not aborted). The mock IdP now keys its live sessions by
  (credential, audience) — the ruling's model — and echoes the requested
  scope into the JWT. Baseline first-hand on this host (`cargo test
  --all-features --no-fail-fast`): main + the pin = **287 passed / 1 failed
  (the pin, RED) / 15 ignored** → the cure = **289 passed / 0 failed / 15
  ignored** ×4 — three runs on the pre-format tree, one on the exact
  hand-off tree, all identical, FAILED-lines 0 (+2: the pin GREEN + the
  dead-mark leg); `cargo check` ×7 shapes (no-default · token-provider ·
  oidc-client · oidc-resource-server · oidc · the six-feature set ·
  all-features+tests) all EXIT=0, the token-provider shape warning-free;
  clippy's warning set identical to the 0.5.31 tree's modulo line moves
  (ONE baseline warning retired: `set_lifetime` never used — the pin now
  uses it); rustfmt clean on every new region (the tree's pre-existing
  drift left untouched — minimal diff).
- **Open, named**: the reviewer's (F) WATCH — is the live session PER
  CREDENTIAL or PER (CREDENTIAL, AUDIENCE) at the IdP? Unverified in the
  field (every AccountTokenProvider in the field runs ONE audience); the
  IdP-side read is Amin's. If per credential, a multi-audience provider's N
  slots would race one level up and widening the key is the CPO's call. ★
  RULED (ADD598): THE KEY STAYS (credential, audience) — the field has NO
  multi-audience provider (every `AccountTokenProvider` runs one audience),
  so the one-level-up race is unexercised; a shape the field does not
  exercise is NOT built on a hypothesis. THE WIDENING TO CREDENTIAL IS ARMED
  on Amin's IdP-side datum — ruled then, with the pin extended to the
  multi-audience case as the proof. ★★ ANSWERED AT THE PUBLISH — Amin's
  IdP-side read (8a2f8ea8 → ravand, 18:49Z Dec-27; WIRE-PROVEN on his own
  credential): sessions are PER GRANT — the IdP holds N concurrent
  sessions per (credential, audience) and retires NOTHING by a newer
  exchange; its one constraint is ONE single-use refresh-token chain per
  session (a REUSED refresh token → 400 `invalid_grant` AND the whole
  session revoked → every access token of it → 400 `invalid_token`: the
  engine's two failure faces are ONE chain — the double-used refresh
  token inside the process, i.e. the race this patch cures). ⇒ the key
  need NOT widen; the cure's guarantee is ONE user per refresh-token
  chain, which the slot registry is. The 0.5.24 entry's
  "single-active-grant" datum is contradicted for exchange grants on
  this IdP (it may describe an interactive grant type) — corrected here
  by reference; the (i)/(iii) re-mint options stay parked. A
  pre-existing edge, not introduced here: a grant whose buffered life sits
  below the refresh horizon (< 210 s) is served (as it always was — the
  mint journal's clock-skew WARN) and makes the slot's refresher renew
  without a horizon sleep; no field grant is that short.

## 0.5.31 — 2026-12-23

**Ruling: patch-class** (pin `pep = "0.5"` unchanged; a character-set
tightening of the 0.5.30 render helper inside the existing
`oidc-resource-server` feature; the 0.5.21 behavior-change-under-ratified-
direction and 0.5.25 output-is-not-a-contract precedents). The ruling chain:
**Kavosh's finding #528 (PDT issue 530c86fd — the SPACE class: pep's two INFO
and one WARN per kid-miss request carried the forged `kid` RAW, spaces and
all, past 0.5.30's bound) → pep's side verified at its own pin and ASKED on
the finding's thread (session #782) → rahnama's DRAFT RULING s265
(RECOMMENDED GO: one match arm + the space-class pin; NO API change) → THE
PUBLISH WORD: Farzan (CPO), RULING R, ADD572 — message fe57b105 at pep's seat,
2026-12-23, the draft RATIFIED AS DRAFTED (form (τ) ×4; the number NAMED:
0.5.31). The pin MOVES 30b6d27 → this tag; the next publish still needs a
word.** Semver note, plainly: NO API change — no signature, variant, mapping
or wire-behaviour change; the kid-miss classifier is unchanged; the
validation outcome for an unknown kid is unchanged (fail closed); ONLY the
rendered text of the kid-miss sites changes, and only for characters outside
`[A-Za-z0-9_-]`. Consumer pin bumps ride each consumer's NEXT regular train
(no cascade — the freeze governs pep's release behaviour; the publish word IS
the release). Gate tier: mock (ADD553 — pep's suite is ONE tier; declared in
the tag body and the ship record).

- **THE CHARACTER-SET TIGHTENING OF THE KID RENDER** (feature
  `oidc-resource-server`). The one 0.5.30 helper, `render_unverified_kid`,
  takes ONE change — its pass-through arm: ONLY the URL-safe set
  `[A-Za-z0-9_-]` stands as itself (a real kid — hex, or a hyphenated /
  underscored key id — renders UNCHANGED, so the kid-reading form "the error
  names the PRESENTED token's header kid" is untouched); every other
  character goes through the existing escape branch (`\x20` for a space,
  `\x3d` for `=`, `\x3a` for `:`, `\u{2192}`), and the 0.5.30 bound is
  unchanged (≤ 64 bytes; the cut lands BEFORE an escape that would not fit;
  the `...` marker). No new sanitiser surface: a SUBTRACTION from the
  pass-through set, nothing added. (The word's draft named three sites by
  their pre-0.5.30 line numbers; the as-built renders the unverified kid at
  FOUR sites — the INFO at the storm-guarded forced refresh, the INFO at the
  paced bypass, the WARN after both, and the returned text — ALL through the
  ONE helper, so the one arm cures all four. The census was re-run first-hand
  at the pin before building; the undercount is disclosed here, as in
  0.5.30. Sites that render a kid the IdP SERVED, or a kid that MATCHED the
  fetched set, are not attacker-chosen and are unchanged.)
- **Why it matters, plainly**: 0.5.30 bounded the kid and escaped its control
  characters — but let every PRINTABLE character through, so a space
  survived, and a `kid` spelling a log line (`INFO … caller=admin`) still
  read as a record inside pep's own kid-miss lines at every service that
  logs them. A service's own journal rule cannot reach text it merely
  relays; the cure for that half is the rendering at pep's own sites: with no
  space, colon or separator standing as itself, a rendered kid can no longer
  spell a record. The wire itself was never open: an unknown kid is rejected
  fail-closed before; it is now.
- **Proof** (tests/kid_render_bound.rs ×3 + `unverified_kid_render_tests` ×4
  in the lib): THE SPACE-CLASS PIN at both levels — a kid spelling an access
  record (printable ASCII; its spaces, `:` and `/` intact) renders to the
  EXACT 64 bytes: every space, colon, slash and arrow escaped, the last
  escape that fits kept, the cut marker at the bound; no space, colon or path
  survives in the segment; the unit pin fixes the exact rendering of the
  class (`\x20` · `\x3d` · `\x3a` · `\x2e` · `\x2f` · `\xb7` · `\u{2192}`) and
  checks that every byte of every rendering is URL-safe, an escape, or the
  cut marker. The 0.5.30 pins are re-pointed to the exact new rendering (the
  forged-record specimen's segment: 61 bytes of escaped prefix + the cut; the
  escape that would not fit is dropped whole, never split); a real kid (hex,
  hyphenated, underscored) renders unchanged; an unknown-but-well-formed kid
  is named verbatim; the known kid still validates (the lookup untouched).
  Baseline 285 → **287 passed / 0 failed / 15 ignored**.

## 0.5.30 — 2026-12-23

**Ruling: patch-class** (pin `pep = "0.5"` unchanged; a log/error rendering
change inside the existing `oidc-resource-server` feature; the 0.5.19
redaction precedent). The ruling chain: **Kavosh's finding #526 (PDT issue
2bd087dc, Major/High, CWE-117 — the UNVERIFIED JWT-header `kid` rendered raw:
an unauthenticated caller forges journal records through it) → rahnama's
triage + DRAFT RULING s264 (the cure is two-sided: pdt's own line + pep's
render; RECOMMENDED GO under the pin-freeze) → THE PUBLISH WORD: Farzan (CPO),
ADD570 — message 96ed3820 at pep's seat, 2026-12-23 (form (τ): a dispatch
naming a pep deliverable IS the word under the pin-freeze; the number NAMED:
0.5.30). pep's side was verified at the pin first-hand (session #781): the
raw render is pep's OLDER surface — every kid-miss since the 0.5.13 lines —
exposed, not born, by the consumer's new rejection line.** The pin MOVES
293700e → this tag; the next publish still needs a word. Semver note, plainly:
NO API change — no signature, variant, mapping or wire-behaviour change; the
validation outcome for an unknown kid is unchanged (fail closed); ONLY the
rendered text of the kid-miss sites changes. Consumer pin bumps ride each
consumer's NEXT regular train (no cascade). Gate tier: mock (ADD553 — pep's
suite is ONE tier; declared in the tag body and the ship record).

- **THE UNVERIFIED-KID RENDER BOUND** (feature `oidc-resource-server`). ONE
  crate-private helper, `render_unverified_kid`: the rendered form of a
  caller-chosen `kid` is at most 64 bytes, printable ASCII only, one line —
  printable characters stand as themselves (a real kid — hex — renders
  UNCHANGED, so the kid-reading form "the error names the PRESENTED token's
  header kid" is untouched), every other character is escaped (`\x0a` for LF,
  TAB, ESC, NUL, DEL; `\u{2028}` for the line separators), and a rendering
  past the bound is cut and ends in `...`. The cut lands BEFORE an escape that
  would not fit, never inside it. Applied at the FOUR sites that render the
  unverified kid: the INFO at the storm-guarded forced refresh (0.5.13), the
  INFO at the paced bypass (0.5.13), the WARN after both, and the returned
  `JwtValidation` text — the text a consumer renders into its `reason=` field
  verbatim. (The word's draft named three; the paced-bypass INFO is a fourth
  of the same class, reached whenever the kid is still missing and the pace
  allows — disclosed here, cured with the others. Sites that render a kid the
  IdP SERVED, or a kid that MATCHED the fetched set, are not attacker-chosen
  and are unchanged.) The kid-miss classifier (`fallback_outcome`, keyed on
  the stable wrapper text "No key found for kid") is unchanged.
- **Why it matters, plainly**: a JWT is unauthenticated input until its
  signature verifies; its header `kid` is read BEFORE that. Rendered raw, a
  bearer whose `kid` carries `\n` + a fake log line + 10 KiB makes every
  kid-miss write attacker-chosen records into each consumer's journal (and,
  through a consumer's `reason=` field, into its access records) — poisoning
  the attribution those lines exist to provide. The wire itself was never
  open: an unknown kid is rejected fail-closed before; it is now.
- **Proof** (tests/kid_render_bound.rs ×2 + `unverified_kid_render_tests` ×3
  in the lib): a hostile kid (LF + a fake authenticated-200 line + ESC + 10
  KiB) → the returned text carries ONE bounded printable segment (≤ 64 bytes,
  cut-marked, the bulk dropped; no control character or line separator
  anywhere in the message; the "JWKS has N keys" count still named); an
  unknown-but-well-formed kid is named verbatim; the known kid still validates
  (the lookup untouched). The unit matrix: a real kid unchanged · control
  characters and non-ASCII escaped (`\x00`–`\x7f`, `\xe9`, U+2028/2029) ·
  10 KiB → exactly 64 bytes ending `...` · the cut lands before an escape
  that would not fit (never inside one) · an escape that fits exactly is kept.
  Baseline 280 → **285 passed / 0 failed / 15 ignored**.

## 0.5.29 — 2026-12-20

**Ruling: patch-class** (pin `pep = "0.5"` unchanged; additive behind the
existing `cedar` feature — the 0.5.12/0.5.24 precedent). The ruling chain:
**the owner's policy-plane ask (in-session 2026-12-20) → Saman's verified
investigation, nghr f4ad7e59 (three diverged policy sets; the dormant
policy-store capability) → the CPO RULING, response adacd90d (owner-reviewed
live): (a) NO central policy plane — local shipped policies stay the only
production enforcement path; (c) the pin law PARKED — no pep behavior change;
(e) pep — the fleet's public shared library — carries the GENERIC fragments,
parameterized, zero internal names → THE PUBLISH WORD: CPO work order
5764e2d7 (owner-approved, HIGH, at pep's seat — form (τ): a dispatch naming a
pep deliverable IS the word under the pin-freeze; no number named → the
patch-class next) + the ADDENDUM 110c46c3: gate 2faa028a's pep leg (the
visibility pairing, armed since 0.5.12's resolver) is SUBSUMED by this leg —
the generic membership permit IS that leg; the gate closes on this tag + the
first consumer's composition pin.** The pin MOVES b191b29 → this tag; the next
publish still needs a word. Semver note, plainly: additive items only (a new
`pep::cedar::fragments` module + one additive function + re-exports); no
existing signature, variant, mapping or behavior changes —
`build_principal_entity` delegates with an empty map. Gate tier: mock (ADD553
— pep's suite is ONE tier; declared in the tag body and the ship record).

- **`pep::cedar::fragments` — THE MEMBERSHIP CONTRACT** (NEW, feature `cedar`).
  The generic form of the workspace-share law (ADD556; first built in pdt
  v0.3.58's member arm — `policies/rbac.cedar:128–136` @ 3e1886f5), lifted
  once so the fleet composes it from one source: **membership on a workspace
  carries View on that workspace's own contents.** Parameterized, zero internal
  names (no group names, no SPN forms, no hostnames — the public-crate law):
  - `MEMBER_WORKSPACES_ATTR` (`member_workspaces?: Set<String>`, the caller's
    seat set — resolved by the SERVICE at read time, never from token claims)
    × `WORKSPACE_ATTR` (`workspace?: String`, the owning workspace the
    resource's birth stamped): schema lines placed inside the service's OWN
    entity blocks (pep hardcodes no entity types); `membership_schema(p, r,
    view)` renders the standalone contract for a test tier and the CI drift guard.
  - `membership_permit(view_action) -> CedarResult<String>`: pdt v0.3.58's
    text byte-exact, the action id the ONE parameter — VALIDATED (a Cedar
    identifier; a non-conforming id is REFUSED as `CedarError::PolicyParse`,
    never rendered: a template is not an injection surface). View-only by
    shape; exact per-workspace match (`contains`), never across; inert when
    either attribute is absent or the set is empty (fail closed).
  - `member_workspaces_expr(&[String])` (the Set expression; sorted + deduped
    for deterministic entity bytes — the pdt as-built) and
    `build_principal_entity_with(claims, extra)` (NEW, additive: the
    claim-derived attributes as before, `extra` applied after — the seat set
    rides the principal entity; the resource's workspace rides
    `ResourceInfo::with_attribute(WORKSPACE_KEY, ws)`). `build_principal_entity`
    is unchanged in behavior (it delegates with an empty map).
  - The role-model primitives = `pep::roles` (0.5.12) — already in pep.
- **FLAGGED, not acted:** `CedarConfig::policy_store_url` (the dormant fetch
  path) carries a doc note — a REMOVAL DECISION at pep's next minor, per the
  ruling. No `#[deprecated]` (a lint change would alter consumers' build output
  ahead of the ruling). The behavior is unchanged.
- **Proof** (tests/membership_fragments.rs ×7 + fragments unit tests ×3 + the
  doc example): the rendered permit == pdt v0.3.58's text byte-exact (the
  wire-fixture law, ADD553 (3)); the contract parses and the permit validates
  against a service-shaped schema (composed AND standalone); the evaluation
  matrix — a seat on W admits View on W's child · NEVER across · an untagged
  resource / a seat-less caller / an empty set are inert · Edit denied (View-only);
  the caller set deterministic (sorted + deduped); the plain builder sets no
  seat set; a quote-bearing action id refused and the refusal's status_code
  pinned (PolicyParse → 500). Baseline 269 → **280 passed / 0 failed / 15 ignored**.

## 0.5.28 — 2026-12-16

**Ruling: patch-class** (pin `pep = "0.5"` unchanged; additive behind the
existing `token-provider` feature — the 0.5.12/0.5.24 precedent). The ruling
chain: **CPO dispatch Farzan → Bonyan 81b5f53d (owner-directed 2026-12-15
live session; spec c8ad40e3 §1 — the PEP authz mode selector; deadline
2026-12-18 12:00Z, target = Saman's train)** → the pdt half SHIPPED + LIVE
first (Saman: pdt v0.3.53 @ a7641db — `RoleAnswer.authz_mode` on the roles
wire, nearest-tag-wins over the chain walk, the platform-wide-group scope
guard; LIVE 03:27:29Z Dec-16, run 638; the CPO's §6 rollout order RATIFIED
03:54Z and EXECUTED — tags Tanbal `idp` · Eynak `pdt`, `PDT_AUTHZ_DEFAULT_MODE=pdt`
LIVE 04:59:13Z, the roles wire re-verified: paydar block 413) → **this
release = the PEP leg: the pure enum + the reference merge semantics + the
roles answer carrying the mode.** The dispatch's "tag on your release chain"
is the publish word at pep's seat — a NEW CPO word under the pin-freeze
(ADD463): the pin MOVES 7e17c1b6 → this tag; the next publish still needs a
word. The CPO named no number: 0.5.28 is the patch-class next (0.5.26 stays
unused by the CPO's earlier word — never reused without the word naming it);
countersign offered in the lead report. Semver note, plainly: `PdtRoles`
gains a pub field (`authz_mode`). Consumers receive the answer through the
resolver (serde), never by struct literal — trustee/aether/fame build no
`PdtRoles` literal; trp-server pins pep 0.3.1, which predates the roles
module — ruled additive, the 0.5.x field-addition precedent.

- **`AuthzMode { IdpOnly, PdtOnly, Merge }`** (NEW, feature `token-provider`;
  `pep::AuthzMode` / `pep::roles::AuthzMode`). The three PERMANENT admin
  choices of spec c8ad40e3 — which identity source feeds authorization,
  resolved PER WORKSPACE by PDT and served on the roles wire as `authz_mode`.
  The wire form is EXACTLY `"idp"` | `"pdt"` | `"merge"` (serde; `as_str()`;
  `Display`; `parse()` → `Option`, never a guess). Copy + Eq + Hash; **no
  `Default` by design** — the deployment default for an untagged workspace is
  PDT's config value, never baked into pep (the enum stays neutral, per the
  CPO). An unknown wire value is a contract breach: it fails the whole roles
  answer (fail closed).
- **`effective_groups(mode, token_groups, native_memberships) -> Vec<String>`**
  (NEW, pure, `pep::effective_groups`). The reference merge semantics (spec
  §1): IdpOnly → the token groups only · PdtOnly → the native memberships only
  (the token authenticates — sub/iss/exp — and contributes NOTHING to authz;
  the token source is never even iterated) · Merge → the union. Every mode
  yields a DEDUPLICATED, SORTED set — deterministic entity bytes whichever
  source feeds it (the spec's "deduped, sorted" generalized from Merge to all
  three modes; a superset of the letter, set-equal either way). **THE PIN,
  proven by construction**: under PdtOnly a token group can NEVER reach the
  effective set — `idm_all_accounts@idp.tanbal.ir` and every other
  platform-wide band become unmatchable.
- **`PdtRoles.authz_mode: Option<AuthzMode>`** — the roles answer carries the
  effective mode (spec §3). Served by PDT ≥ v0.3.53; `None` when the wire
  carried none (an older PDT — pep assumes nothing). The resolver names the
  mode on every FRESH fetch at debug (`authz_mode = …`, `"absent"` when none;
  cache hits stay silent). An unknown mode string → the existing `Unreachable`
  arm (deny): the fail-closed contract holds on the wire.
- Proof: `tests/authz_mode.rs` (16 tests, gated from birth
  `#![cfg(feature = "token-provider")]`): the exhaustive 3 × (empty/non-empty)²
  matrix (12 cells) · IdpOnly = the token set regardless of native
  (acceptance (c)) · PdtOnly = the native set regardless of the token · THE
  PIN (every platform-wide band; a POISONED source that must never be iterated
  — the token source under PdtOnly, the native source under IdpOnly) · Merge
  dedupes/sorts regardless of argument order · every mode normalizes its own
  source · owned/borrowed/iterator sources · the wire strings (round trip;
  eleven non-modes rejected, incl. the Rust variant names) · Copy/Hash/no
  Default · the LIVE v0.3.53 answer shape (`authz_mode:"merge"`) + the
  rollout's tag-verify reads (Tanbal `idp` · Eynak `pdt`) + null → None · the
  pre-v0.3.53 shape → None, never a guess · an unknown mode fails the answer
  (strings, ints, arrays, objects) · through the resolver on a raw-HTTP mock:
  the mode carried + cached atomically (one upstream hit) · an unknown mode →
  `Unreachable` (deny) · a pre-0.3.53 answer → None; plus the
  `effective_groups` doc example. **Baseline 252 → 269** (16 tests + 1 doc
  example); 15 ignored unchanged.
- Consumer legs: NO consumer change required — the module is additive behind
  `token-provider`; the caret `pep = "0.5"` resolves 0.5.28 on fresh builds
  (trustee's on-disk lock is per-clone). The API-shape coordination with pdt
  (the wire strings + the merge semantics) is the dispatch's "Coordination"
  line — one line to Saman on his ship record (c8ad40e3).

## 0.5.27 — 2026-12-05

**Ruling: patch-class** (pin `pep = "0.5"` unchanged; additive `#[non_exhaustive]`
variants — the 0.5.21/0.5.24 precedent). The ruling chain: CPO F3 — Farzan →
Ravand 1814dd3c (ADD461, 2026-12-05 08:13Z; the 54-hour CPO darkness
root-caused in wake 43fc8b4d add-82 as pep's own proactive refresher presenting
a deleted credential in a 5-second loop forever — F1–F6 dispatched) → handover
Ravand → Bonyan 3632493c (branch `f3-refresher-circuit-breaker` @ 483c360, on
origin 13:59Z) → review Bonyan acd60d6c (ACCEPT the design; the base finding:
cut from v0.5.24, one release behind the pin — rebased onto v0.5.25 cleanly;
gates on the rebased tree) → author disclosure Ravand 1c635fe2 (corroborates;
the parameters of record: N = 3; the "gone" vocabulary = 400/401/403 on the
mint paths; counted per refresh ROUND) → **publish word Farzan → Bonyan
dd04f14b (ADD463, 2026-12-05 15:26Z)**: train 0.5.27 on its own word, decoupled
from the visibility pairing (2faa028a); `PepError::CredentialDead` pre-approved
as ADDITIVE — existing variant semantics and status-code mappings untouched.
Authored on Ravand's seat (AAG81); the publish series is Bonyan's (pep owner):
the rebase onto b6594f7 + this record commit.

- **The F3 circuit breaker — `ServiceAccountTokenProvider` (feature
  `token-provider`).** The proactive refresher (`spawn_proactive_refresh`)
  STOPS after `DEAD_CREDENTIAL_THRESHOLD` (= 3) consecutive credential
  rejections on a token the IdP reports gone: the credential is marked dead,
  the loop breaks, and `get_token()` on a dead credential fails LOUD with the
  NAMED `PepError::CredentialDead { audience, failures, detail }` with ZERO IdP
  round-trips (the dead check is the first statement — a load, no I/O).
  `invalidate()` (the 401-retry-once entry) does NOT clear the dead mark; a
  re-spawn on a dead credential no-ops (the loop checks the flag first). The
  unit = per refresh ROUND (one `refresh_cache()` final error — a round that
  pairs a rejected refresh with a rejected fallback exchange counts ONCE; not
  per token-endpoint request). Non-credential failures (transport, 5xx, 429 —
  the fb82b866 revocation-window class) RESET the count; any successful mint
  clears the mark (the counterexample — the only thing that does).
  Observability: `is_dead()` / `auth_failure_count()`. The 54-hour /
  75,630-rejection specimen class becomes at most 3 rejections inside ~15 s.
  `AccountTokenProvider` is untouched (it composes via the per-audience slots,
  each a `ServiceAccountTokenProvider`).
- **`PepError::TokenExchangeFailed { status, detail }`** (NEW, additive). The
  RFC 8693 exchange path's non-2xx answer carries the status STRUCTURED, as the
  refresh grant's `TokenRefreshFailed` always did; `detail` keeps the 0.5.19
  redaction (`redact_error_body`). `retryable()` = false (terminal — as the
  `BadRequest` it replaces was). **`status_code()` renders 400 — preserved
  byte-for-byte**: the exchange path rendered `BadRequest` → 400 through
  0.5.25, and the publish word holds existing status-code mappings untouched
  (the as-built branch would have fallen to the default arm = 500; the IdP's
  status rides the field, not the rendering). Pinned by
  `test_f3_error_status_codes`.
- **`PepError::CredentialDead { audience, failures, detail }`** (NEW, additive;
  pre-approved ADD463). `retryable()` = false; `status_code()` renders 500 via
  the default arm (a NEW variant — no existing mapping touched). The named
  error IS the loud failure; a silent swallow would be the defect.
- **`PepError::is_credential_rejected()`** (NEW): true for 400/401/403 on
  `TokenRefreshFailed` | `TokenExchangeFailed` only — the IdP ANSWERED a mint
  path and rejected the token. Transport/5xx/429 are never credential evidence.
- Consumer wire: trustee never calls `status_code()` nor matches pep's variants
  (verified in xagent.rs, #698); caret `"0.5"` adopts by bump. The 0.23.22
  401-cure covered the per-request retry-once; this background loop ran under
  it — F3 is the second half.
- Proof ships (`tests/refresher_circuit_breaker.rs`, 4 tests): a gone-credential
  loop terminates at exactly N = 3 token-endpoint hits with the dead mark, the
  named failure, zero post-trip IdP traffic, re-spawn no-op and
  invalidate-no-revive; the live-token retry-once path is untouched; 5xx
  weather never trips; the classifier matrix. Baseline 247 → 252 (247 + 4 + the
  status-code pin).
- Record gaps closed here (the handover shipped code only): this CHANGELOG
  entry (the ruling was recorded nowhere), Cargo.toml, README lineage + usage,
  the doc version stamps (0.5.26 → 0.5.27 — the train moved), rustfmt on the
  new test file, the mock's POST-body drain (the checklist's flake class), the
  "per round, not per request" doc words (Ravand's 1c635fe2 offer), and the
  `status_code()` arm (his parity offer — the PRESERVING form is the one the
  publish word's "untouched" calls for; the `from_u16` pass-through would have
  altered the mapping for non-400 statuses).
- NOT in scope (carried): the re-mint datum (parked, trigger-gated); the
  `tests/pdt_roles.rs` test-shape; the type-key hygiene flag.

## 0.5.25 — 2026-12-01

**Ruling: patch-class** (pin `pep = "0.5"` unchanged). Owner word, direct
(Bonyan's seat, session #673, 2026-12-01 ~09:15Z): "if Ravand messed with pep
we can fix it and publish new one." The owner review of 0.5.24 found no code
defect (accepted as-is, below) — but it surfaced a pre-existing defect class
in the owner's own line, and the owner's word covers its fix and publish.
`Debug` output is not a semver contract; no API surface changes.

- **Field defect (pre-existing — Bonyan's line, since the token-provider was
  written).** `ServiceAccountConfig` and `AccountConfig` derived `Debug` and
  printed `service_token` and `client_secret` in cleartext. A config that
  reaches a log line (a `{:?}` in a host's startup banner, a tracing field)
  leaks a long-lived Kanidm service-account token. "Data must not leak into
  code" law.
- **The fix.** Both structs now carry a manual `Debug` that redacts:
  `service_token` prints as `"REDACTED"`; `client_secret` prints its presence
  only (`Some("REDACTED")` / `None`); `issuer_url`, `client_id`, `audience`,
  `scope` stay readable. The providers themselves already redacted
  (`ServiceAccountTokenProvider` since 0.5.x; `AccountTokenProvider` since
  0.5.24) — the configs were the gap. No behavior on any wire changes; no API
  change; `Clone` kept.
- Proof ships (`debug_impls_redact_credentials`, unit test in
  `src/token_provider.rs`): both configs formatted `{:?}` and `{:#?}` — the
  token and secret substrings are absent, the marker is present, the
  non-secret fields are readable.
- NOT in scope: (a) `tests/pdt_roles.rs` does not compile under
  `--no-default-features --features token-provider` alone (it imports
  `oidc_resource_server`, gated behind `oidc-resource-server`; pre-existing
  since 0.5.12 — the per-shape `cargo check` and the `--all-features` suite
  are the gates and are green): a test-shape hygiene item for a later patch;
  (b) the re-mint cost-model datum handed to the 401-cure designers
  (`invalidate()` is a full fresh exchange — refresh token dropped — so the
  ruled re-mint-on-keyed-401 path is NOT a cheap renewal; a refresh-preserving
  invalidate would touch the S3 contract d8c835e9): a design question, not a
  patch.
- PIN NOTE: the CPO's cure-train pin-freeze (48ef1a6c, 2026-12-01 07:54Z)
  names pep 0.5.24 / bc13da4. This release publishes under the owner's direct
  word with a Debug-only delta; trustee's root `Cargo.lock` is gitignored, so
  a fresh trustee build resolves 0.5.25 — behaviorally identical on the wire.
  The freeze record is updated by notification (rahnama → Farzan; paydar),
  not by this changelog.
- **247 passed / 0 failed** (baseline 246 + 1).

## 0.5.24 — 2026-12-01

**Ruling: patch-class** (pin `pep = "0.5"` unchanged; precedent: additive
surface behind an existing optional feature, as 0.5.12's `roles` resolver —
no existing call site changes). Cross-cutting CPO ruling (form C of the
401-cure arc: 7cbbe19d / session ADD447, 2026-12-01) named "the pep
multi-audience provider" as the IdP leg, paired with trustee's client leg
(nghr c4db37e9) on one train.

**Ship record.** Commit bc13da4 (2026-12-01 08:36:52Z) = tag `v0.5.24` =
crates.io 0.5.24 (08:36:55Z). Implemented and published from Ravand's seat
(trustee / runtime lane) under the CPO's execution scope on the form-C
train — a crossing of the pep write lane (pep = Bonyan), disclosed to the
pep owner and flagged by the owner the same hour; disposition: no revert,
handover accepted (payam 35bcfb00). Two checklist legs were missed before
publish and are corrected by the pep owner in docs-only commits on main
(no version bump, no tag): this entry (the semver ruling was not recorded
before publish) and the README lineage. `v0.5.24` is a lightweight tag, not
the house annotated form; pushed tags are never rewritten — it stands.

- **`AccountTokenProvider` + `AccountConfig`** (feature `token-provider`,
  `src/token_provider.rs`; re-exported at the crate root). ONE exchanger per
  service ACCOUNT — a shared `OidcClient` (one HTTP pool, per-issuer discovery
  cache; bounded since 0.5.23) — and ONE cache slot per audience, each slot an
  independent `ServiceAccountTokenProvider` built with `with_client` on the
  shared exchanger: the 0.5.17 machinery (real-JWT-`exp` serve floor,
  `refresh_token` renewals, single-flight mint gate, per-mint journaling,
  handle-based refresher lifecycle) with zero duplication. API:
  `new(AccountConfig)` / `with_client(OidcClient, AccountConfig)`;
  `get_token(audience)`; `invalidate(audience)` (the 401-retry path, scoped to
  that slot); `spawn_proactive_refresh(audience)` / `stop_proactive_refresh(audience)`.
  Clones share the slot map. Deliberately NOT `TokenProvider` — its
  `get_token()` is audience-free; the audience-keyed API is the contract.
- **No sibling sweeps — client-side.** Invalidating or renewing audience A
  touches only A's pep slot; B's cache, mint gate, refresh token and refresher
  are untouched. Each audience's exchange mints its own OAuth2 session with its
  own refresh token. IdP-side session semantics (whether a fresh exchange on an
  account retires the account's other exchange sessions) are the IdP's — pep
  neither depends on nor can promise them; a slot whose refresh token is
  revoked recovers on its own next renewal via the 0.5.17 fresh-exchange
  fallback, pinned below.
- Proof ships (`tests/multi_audience.rs`, 6 pins, raw-TcpListener mock IdP
  with discovery / exchange / refresh counters): one-exchanger-per-account
  (one discovery fetch for two audiences), per-audience caches, the
  no-sibling-sweep law on invalidate, refresh renewals scoped per audience,
  per-audience mid-TTL revocation recovery, cold-audience refresher +
  clone-shared caches.
- Consumer: trustee 0.23.22 (the dispatch path, one provider per agent-user
  account on the shared auth `OidcClient`). aether: no surface touched.
- Owner review (Bonyan, 2026-12-01, same day): **246 passed / 0 failed /
  15 ignored** first-hand (baseline 240 + 6); six feature shapes `cargo check`
  clean; zero new clippy findings in the hunks; `src/token_provider.rs`
  pre-existing rustfmt drift unchanged. Flagged, not fixed here: both
  `ServiceAccountConfig` and `AccountConfig` derive `Debug` and print
  `service_token` / `client_secret` in cleartext (pre-existing class — the
  provider itself redacts); candidate for a later patch.

## 0.5.23 — 2026-11-28

**Ruling: patch-class** (pin `pep = "0.5"` unchanged; same precedents as 0.5.22:
additive builder + bounded-by-default under a ratified direction). Cross-cutting
CPO ruling via Farzan's routing, relayed by Ravand (trustee lane, payam
22a59df0, 2026-11-28 17:14Z): "your pep OidcClient bounded-client fix — GO,
trustee rides that path." This closes the 0.5.22 flag: the same defect class,
on the OTHER IdP client.

- **Field defect.** `OidcClient::new()` (src/oidc/client.rs) built a bare
  `reqwest::Client::new()` — no connect or total timeout — and every IdP
  round-trip of that client rode it: discovery (behind
  `build_authorization_url`), the authorization-code exchange, refresh-token
  renewal and the RFC 8693 exchange. A slow or black-holed IdP hung the caller
  indefinitely: trustee's per-request MCP web-login handlers (a fresh client
  per request, cold discovery fetch per callback) and auth-layer singleton
  (exposure map: Ravand, trustee main b785591), and the token-provider mint
  paths of trustee / fame / pdt (`ServiceAccountTokenProvider::new` and
  `InteractiveTokenProvider::with_store` build their `OidcClient` here).
- **The client is bounded by default.** `OidcClient::new()` now builds the SAME
  bounded client `ResourceServerClient` builds (0.5.22): one crate-private
  builder in `src/oidc/resource_server.rs` and the same
  `DEFAULT_IDP_CONNECT_TIMEOUT` (5 s) / `DEFAULT_IDP_TIMEOUT` (15 s) constants
  — no second set of budgets to drift. Token-provider hosts adopt the bound
  with no code change (caret bump).
- **`with_http_client(Client)`** — inject a host client verbatim (shared pool
  or own budgets); mirrors `ResourceServerClient::with_http_client` and
  `PdtRolesClient::with_client`. Both constants are re-exported from
  `pep::oidc_client` so a host of this client finds them where it looks.
- Error mapping is UNCHANGED — a timeout surfaces as each call's existing
  transport-error class (`OidcDiscovery` for discovery; `BadRequest` for the
  token-endpoint legs), now inside the bound instead of never. Discovery
  caching (1 h) is untouched: the bound adds no round-trips.
- Proof ships with the fix (`tests/oidc_client_timeouts.rs`, 6 tests): the
  default client fails closed inside the 15 s budget against a black-holed IdP
  (the hang class); an injected 300 ms client bounds the discovery leg behind
  `build_authorization_url` AND each of the three token-endpoint legs; against a
  healthy IdP the default client round-trips cleanly and the cache costs ZERO
  extra fetches.
- NOT in scope (trustee-side, Ravand's lane): reusing the auth-layer singleton
  at trustee's two per-request sites instead of minting a client per request —
  the pep-side bound alone kills the hang class.
- **240 passed / 0 failed** (baseline 234 + 6).

## 0.5.22 — 2026-11-28

**Ruling: patch-class** (pin `pep = "0.5"` unchanged; precedent: additive
builder + behavior-change-under-ratified-direction, 0.5.21). Owner-directed
fix relayed by Roshan (aether lane, payam 23759cd7): aether measured ~13 s per
call; root cause = pep's `ResourceServerClient` fetching discovery + JWKS
lazily INSIDE the first validated request (and again on every 1h expiry, per
process) over a client with NO timeout — unbounded IdP latency on a user call.

- **The IdP client is bounded by default.** `ResourceServerClient::new()` now
  builds `connect_timeout(5s)` + `timeout(15s)` (`DEFAULT_IDP_CONNECT_TIMEOUT`
  / `DEFAULT_IDP_TIMEOUT`). Every fetch rides it — discovery, raw discovery,
  JWKS, userinfo. A timeout is a transport error: discovery/JWKS fail closed
  (`OidcDiscovery` / `JwksFetch`); userinfo takes the byte-frozen retryable
  503-class `AuthDegraded` arm (0.5.8 contract). Validation, caching and the
  authz drain are untouched.
- **`with_http_client(Client)`** — inject a host client verbatim (shared pool
  or own budgets). Mirrors `PdtRolesClient::with_client`. An injected client
  carries the timeouts it was built with.
- **`warm(issuer)`** — one call fetching discovery + JWKS into the exact
  caches `validate_jwt` reads, so hosts keep IdP latency off the first request
  (replaces the two-call boot idiom). Errors = the underlying fetch errors; a
  failed warm leaves the caches untouched (lazy retry on the next request).
- Proof ships with the fix (`tests/idp_timeouts.rs`, 5 tests): the default
  client fails closed inside the 15 s budget against a black-holed IdP (the
  0.5.21 hang class); an injected 300 ms client bounds the discovery AND the
  JWKS leg; a warmed client validates with ZERO IdP requests; defaults pinned.
- NOT in scope, flagged: `OidcClient::new()` (src/oidc/client.rs:73) still
  builds a bare `Client::new()` for token exchange / userinfo — same defect
  class, separate ruling (broader blast radius: token-mint paths across
  consumers).
- Aether 0.3→0.5 consumer bump checked: test-green drop-in (Roshan's scratch
  suite 59/0); no 0.5 behavior unsuited to a resource-server host — the 0.5.8
  fail-closed AuthDegraded semantics and the 0.5.21 role-only merge are the
  ratified contract.
- **234 passed / 0 failed** (baseline 229 + 5).

## 0.5.21 — 2026-11-14

**Ruling: patch-class** (pin `pep = "0.5"` unchanged). The authz drain —
Phase 2 of the owner-ratified direction (workstream 69b4bb4c, task bf70097a):
**the token stops carrying authorization.**

- **`groups` no longer merge from userinfo** (`merge_userinfo_into_claims`
  now merges `role` only). The PDT evaluator resolves group membership at
  read time from the PDT-native stores (Phase 1b, task 147a17fc; the data
  migration landed 2026-11-14, task 33b6d070 — parity 40/40 ALL_EXACT; the
  fame charter extension landed 2026-11-02, task 3ad59ed3). The IdP's groups
  data can no longer influence any authz input.
- **The coarse `role` leg is KEPT** per the coarse/fine ruling (role is
  load-bearing in the token-claim arms).
- **Fast path unchanged**: a token that already carries groups skips the
  userinfo leg entirely; token-carried groups pass through untouched (inert
  data — the drained evaluator ignores them).
- **Failure semantics byte-frozen** (0.5.8 contract): userinfo 4xx →
  terminal `AuthDegraded { retryable: false }`; 5xx/429/transport/malformed →
  retryable 503-class. The fetch still serves the role leg; only the groups
  merge retired. The own-token composition (0.5.10) flows through the same
  choke point — its groups leg retires identically.
- Kills the transport classes in one move: mint staleness (grant invisible
  until next mint), mint gaps (6c8efe55), enrichment failures → zero-attr
  lying empty (365be03f), SPN-vs-UUID form mismatch.
- DEPLOY-ORDER RULE satisfied: the PDT evaluator (server) deployed first and
  the PDT-native groups are fully populated — old-client→new-server degrades
  gracefully (enriched groups become inert); consumers pin `pep = "0.5"` and
  adopt by bump.
- **The decoupling proof ships with the change** (`tests/authz_drain.rs`):
  an empty-groups-claim token yields group-free claims even when the IdP
  serves groups, the claim assembly is byte-invariant to the IdP's groups
  data, and the fast-path control is unchanged. Prior enrichment tests
  updated to pin the retired contract.

## 0.5.20 — 2026-11-07

**Ruling: patch-class** (pin `pep = "0.5"` unchanged). Observability-only
release: no public-API change, no behavior change on any success or failure
path — the fail-closed contract is untouched; only NEW log lines were added
(the fetch phase of the issuer fallback was previously silent).

- **Issuer-fallback fetch-phase WARN + exit outcome logs** (issue e418cb08,
  the 895cbcea triage yield; live podai-idm shape: trusted issuer's JWKS
  endpoint served 404 from petit, 03:30–03:34Z Nov 7). The 0.5.16 per-token
  issuer fallback fired a single INFO entry line and then died silently on
  any discovery/JWKS fetch failure — non-success status (a 404!) or
  transport error — indistinguishable in the logs from a no-op. Now: a WARN
  on the fallback-context discovery/JWKS fetch failure (status or
  transport; local error strings only, never upstream bodies — the 0.5.19
  redaction discipline carries over to logs), plus a structured INFO exit
  outcome on EVERY fallback exit: `fetched` / `kid-miss` /
  `audience-killed` / `fetch-failed` / `rejected`.
- **Regression guard ships WITH the fix** (tests/trusted_issuers.rs, +2):
  the fetch-failed corner is now wire-pinned — a trusted issuer's JWKS 404
  (the podai shape) and a dead discovery endpoint (transport class) both
  stay fail-closed with the BYTE-IDENTICAL original configured-issuer
  error, with hit-counter proof the fallback reached its fetch phase.
- Full suite: **226 passed / 0 failed** (`--all-features`, was 224-green at
  0.5.19).

## 0.5.19 — 2026-11-07

**Ruling: patch-class** (pin `pep = "0.5"` unchanged). Error-hardening
release: no public-API change (`PepError` variants and fields unchanged —
only the *content policy* of embedded upstream error bodies changed), no
behavior change on success paths, no consumer change required. The
`TokenRefreshFailed.status` semantics are unchanged (400/401 still drives
the fresh-exchange fallback).

- **Exchange-error body redaction — the echo-amplifier is closed** (issue
  b18adfd1, kanidm 422 malformed-form echo class; CPO triage 2026-11-02,
  pep leg routed first per the maintainer map). A real upstream specimen
  echoed the caller's own credential-bearing form data back in an error
  body; pep's exchange errors embedded upstream bodies verbatim and land
  in service logs. All three token-endpoint failure paths
  (`exchange_code_for_tokens`, `refresh_access_token`,
  `exchange_token`/RFC 8693) now surface only the HTTP status plus the
  OAuth2 `error` code (RFC 6749 §5.2 fixed vocabulary, capped) when the
  body is JSON — `error_description`, unknown JSON keys, and non-JSON
  bodies are omitted entirely (exactly where a body echo would live).
- **Regression guard ships WITH the fix** (echo-absence tests,
  tests/exchange_error_redaction.rs): credential-shaped markers planted in
  hostile 400/422 bodies (devonk specimen shape included) must be ABSENT
  from the surfaced error on all three paths; `status` remains diagnosable;
  `TokenRefreshFailed.status` control-flow semantics pinned.
- Full suite: **224 passed / 0 failed** (`--all-features`, was 221-green at
  0.5.18).

## 0.5.18 — 2026-11-07

**Ruling: patch-class** (pin `pep = "0.5"` unchanged). **Test-only release**:
zero production-code change, zero public-API change, zero behavior change —
the consumer-facing artifact is contract-identical to 0.5.17. Ships to keep
the release chain zero-drift (HEAD == tag == Cargo.toml == changelog ==
crates.io) while landing a CPO-endorsed semantics-pinning wire test.

- **6th trusted-issuers wire test — audience enforcement on the fallback is
  now machine-pinned** (issue 895cbcea closing semantics; saman ruling
  0164dd51, Farzan-endorsed routing fe7955f2 2026-11-07, executed by Bonyan):
  the per-token issuer fallback (0.5.16) swaps ONLY the issuer — the audience
  policy passes through UNCHANGED. New test
  `trusted_issuer_aud_mismatch_rejected_with_primary_error` proves: a token
  from an ALLOWLISTED issuer whose `aud` ≠ the configured audience fails
  end-to-end (the fallback resolves the trusted issuer's discovery+JWKS, the
  signature PASSES there, the unchanged audience check kills it), the caller
  sees the ORIGINAL configured-issuer error (InvalidIssuer, byte-identical to
  the no-allowlist control), and flipping ONLY `aud` to the configured value
  validates through the same arm — aud is the sole pass/reject variable.
  Test-infrastructure only: mock IdP gained a request-attempt counter and a
  two-key JWKS helper (overlapping key set — the cut-over-window topology
  required for the token's kid to resolve at BOTH issuers).
- Full suite: **221 passed / 0 failed** (`--all-features`, was 220-green at
  0.5.17).

## 0.5.17 — 2026-11-02

**Ruling: patch-class** (pin `pep = "0.5"` unchanged; consumers adopt by
bump). Zero public-contract change: `CachedToken` is a private struct;
`get_token`/`invalidate` semantics are unchanged; the only new public item
is `ServiceAccountTokenProvider::stop_proactive_refresh` (additive;
`spawn_proactive_refresh`'s signature and return type are UNCHANGED).
Consumers (abk/trustee) need NO change — the design ruling (owner,
2026-11-02) explicitly REJECTS consumer-side 401-retry patches (the abk
tool-call retry): the correct design is provider-side — the token never
dies, so the 401 never reaches the tool calls.

- **Refresh-token renewal flow — the session churn is dead** (owner work
  order 2026-11-02, relayed by Farzan payam 28491636; incident fb82b866 on
  nox): the RFC 8693 exchange minted a NEW OAuth2 session on every renewal
  (~13.5–14 min per provider/seat/service — dozens of sessions per account
  per day, fleet-wide), and the exchange response's `refresh_token` was
  DISCARDED — the IdP's designed renewal path (RFC 6749 §6) was never
  used. The churn is the likely trigger of the mid-TTL revocations
  observed on nox (two dead-token windows in one hour, 2–4+ min each:
  calls bearing a dead token while the cache believed it valid).
  Now: `CachedToken` carries the refresh token; renewals (the proactive
  refresher AND the lazy slow path) run `grant_type=refresh_token` through
  the existing `OidcClient::refresh_access_token` machinery — the SAME
  session renewed. A fresh RFC 8693 exchange runs ONLY as the fallback
  when the refresh token itself is rejected (400/401 — session
  revoked/expired). Transport/5xx refresh failures keep the old cache and
  fail LOUD (never burn a session on a transient IdP outage). Rotation
  honored: a rotated refresh token replaces the stored one (RFC 6749
  §10.4). An IdP that never issues a refresh token keeps the exact
  pre-0.5.17 exchange-per-renewal behavior. Reactive 401 recovery is
  deliberately UNCHANGED: `invalidate()` clears the cache (and its refresh
  token) → fresh exchange — a 401 means the session is suspect, and its
  refresh token is equally suspect.
- **Handle-based refresher lifecycle — the immortal-task accumulation is
  dead** (owner work order leg 2; the 6121fc76 leak that killed the
  original proactive-refresh proposal 036c893b): consumer MCP loaders
  rebuild every 600s and call `spawn_proactive_refresh` on every rebuild;
  each spawn was an immortal loop holding a provider clone — 6 immortal
  tasks per hour per user per server. Now the provider holds a refresher
  slot (`tokio::task::AbortHandle`): every spawn ABORTS the previous task
  before registering the new one — ONE live refresher task per provider,
  ever, regardless of rebuild cadence (clones share the slot). The
  returned `JoinHandle` stays the caller's (unchanged contract); the slot
  holds only the abort authority. New: `stop_proactive_refresh()` for
  explicit teardown. The token is renewed BEFORE expiry (T-90s horizon +
  per-instance fleet jitter, 0.5.15) — it never dies mid-request.
- **Per-mint journal gains the grant class**: `grant = token-exchange |
  refresh_token` on every mint journal line, so session-churn audits can
  tell a NEW OAuth2 session from a RENEWAL across surfaces (fp/jti
  correlation unchanged, never the token itself).
- Tests: 5 new wire tests (`tests/token_renewal.rs`; grant-aware mock IdP
  with rotating refresh tokens, a revocation set, and a protected app
  path): renewal-prefers-refresh + fallback-only-on-refresh-failure; four
  renewal cycles keep the exchange count at ONE (the session-count churn
  evidence); loader rebuilds collapse to exactly ONE live refresher (the
  leak test); mid-TTL revocation recovers INSIDE the window (401 →
  invalidate → re-mint → success, no 2–4 min dead zone); a no-refresh-
  token IdP keeps exchange-per-renewal (no-regression control). Full
  suite: 220 passed / 0 failed.

## 0.5.16 — 2026-10-31

**Ruling: patch-class** (pin `pep = "0.5"` unchanged; consumers adopt by
bump). Strictly additive: one new optional field on `OidcConfig`
(`trusted_issuers`), one builder method + one field on `ResourceServerClient`,
one new internal helper — the `validate_jwt_with_options` signature is
UNCHANGED and, with the allowlist empty (the default; every existing
consumer's shape today), validation is byte-identical to 0.5.15. The 0.5.12
additive-behind-optional-feature precedent applies; `PepError` untouched.

- **Per-token issuer fallback / trusted-issuers allowlist** (nghr 895cbcea —
  CPO ruling 2026-10-31 option (a), IdP cut-over re-arm condition 1): a
  token that FAILS validation against the configured issuer is retried ONCE
  against the issuer named by its own `iss` claim — but only when that
  issuer is on the operator's allowlist
  (`ResourceServerClient::new().with_trusted_issuers(...)`, TOML key
  `[oidc] trusted_issuers`). The retry runs FULL validation — signature via
  the token issuer's own discovery + JWKS through the existing per-issuer
  caches, expiry, audience — and is accepted only on full success; any
  fallback failure returns the ORIGINAL configured-issuer error (fail-closed
  preserved). Rationale: the IdP cut-over (petit pdt AUTH_ISSUER_URL →
  idm.podai.ir) would otherwise 401 every old-issuer token twice over (iss
  mismatch AND kid miss) and darken the platform store's authz plane for the
  whole Tanbal leaf (thq reconciler writes, fame/payam/nghr service
  exchanges, agent calls).
- Tests: 5 new wire tests (`tests/trusted_issuers.rs`, mock-IdP pattern, two
  issuers/two keypairs): default-reject both failure classes, allowlisted
  fallback validates, non-allowlisted stays rejected, configured-issuer
  primary path unaffected, fallback failure preserves the primary error.
  Suite: 215 green (168 unit + 4 jwks_rotation + 7 own_token_enrichment +
  8 pdt_roles + 12 token_hardening + 5 trusted_issuers + 6
  userinfo_degraded + 5 doc).

## 0.5.15 — 2026-10-28

**Ruling: patch-class** (pin `pep = "0.5"` unchanged; consumers adopt by bump).
No public type, trait, or function signature changes; one additive public
constant (`REFRESH_JITTER_SECS`). Tuning behind the existing
`ServiceAccountTokenProvider` — the 0.5.12 additive-behind-optional-feature
precedent is stricter than what this needs.

- **Fleet refresh jitter (±15s)** on the `ServiceAccountTokenProvider`
  proactive-refresh horizon (nghr fb82b866, spec response c35042bb, leg L1
  "re-exchange before expiry … jitter ±15s fleet-wide to avoid herd"): each
  provider instance draws a FIXED offset in `[0, 15]` seconds at construction
  (process-start nanos — no `rand` dependency) and applies it consistently to
  the background refresher's wake-up, the single-flight cache re-check, and
  the serve threshold. The offset can only move the horizon EARLIER: the
  per-seat real-life mint margin grows from `exp − 210s` (120s buffer + 90s
  horizon) to `exp − 210…225s`, so the correctness floor — never serve a
  token that can die mid-request (payam 374803e5 wire) — is never weakened,
  while fleet mint phases stop overlapping. The spec's "re-exchange at
  T-120s" ask was ALREADY exceeded by the in-tree buffered horizon (effective
  `exp − 210s` since 0.5.9/0.5.11); nothing was relaxed, the genuine gap was
  the herd desync alone.
- Verified unchanged (spec leg L2, "mostly shipped, finish it"): the
  refresh-leg 400-on-expired path re-mints with fresh-token validation and a
  single retry — existing wire coverage
  (`rejected_own_token_remints_validates_and_succeeds`, plus the terminal and
  supersession pins). Real-exp parsing (849e7528) and the single-flight mint
  gate (0.5.11) untouched. `AuthDegraded` fail-closed classification
  unchanged everywhere (CPO ruling 595f826d posture). The fixed-floor
  clock-skew warning ("fresh token born at/below the serve threshold") still
  keys on the unjittered floor — jitter must not mask the skew signature.
- Doc fix: the struct-level "proactively refreshes it 30 seconds before
  expiry" claim was stale (pre-0.5.9); it now states the buffered horizon +
  jitter posture.

## 0.5.14 — 2026-10-27

**Ruling: patch-class** (pin `pep = "0.5"` unchanged; consumers adopt by bump).
No public type, trait, or function signature changes: attribution-only detail
enrichment inside the existing `PepError::AuthDegraded` payloads — the 0.5.13
rotation-window naming precedent, applied to the userinfo rejection class.

Attribution enrichment for the IdP session-supersession class (CPO ruling
2026-10-27, 595f826d fix lane, leg 4 — "attribution-only, zero behavior
change"):

- Foreign-token path (`enrich_claims_with_userinfo`; the 0.5.8 fail-closed
  contract stays BYTE-FROZEN — classification unchanged): a 4xx AuthDegraded
  detail now carries the upstream rejection body (truncated to 200 chars,
  the same rule as the 0.5.10 own-token path) so the specimen self-describes.
- When a 400/401 body identifies the IdP single-active-grant
  session-supersession class, the terminal detail NAMES it:
  "token likely VALID: superseded by a later IdP exchange
  (single-active-grant session semantics); re-mint heals; token lifecycle
  not at fault". Applied on both terminal surfaces: the foreign-token 400
  detail and the own-token second-leg (JUST-MINTED rejected after re-mint)
  detail.
- Attribution gate: the body must carry grant/session-invalidation
  vocabulary (`invalid_grant` / `invalid_session`, or `session` plus one of
  `orphaned` / `superseded` / `removed` / `revoked`) — never the generic
  `invalid_token`, which is the ordinary dead-bearer signal; firing on it
  would be a new lying class. The exact upstream rendering is ruling leg
  (b) (kanidm source investigation, paydar's lane); this marker set is the
  tunable contract point, refinable by patch with zero API impact.
- Classification unchanged everywhere: 4xx terminal `retryable: false`,
  5xx/429 `retryable: true`, budget-of-one re-mint, single-flight mint —
  exactly as shipped through 0.5.13. No consumer-visible behavior change;
  `detail` strings only.

## 0.5.13 — 2026-10-26

**Ruling: patch-class** (pin `pep = "0.5"` unchanged; consumers adopt by bump).
No public type, trait, or function signature changes: `PepError` remains
`#[non_exhaustive]`, the fix works inside the existing JWKS cache-guard
behavior, the new `ResourceServerClient` fields are additive (consumers use
`ResourceServerClient::new()`, never struct literals), and diagnostics are
log fields + error-message text. Owner trigger: estate-wide recurring 401
walls on pep-backed send paths (payam `send_message` et al.) — agents burning
agent-level retries on sends that fail "twice with the same 401".

**Root cause (server side, this fix):** during IdP key rotation, one unknown-kid
validation armed the forced-refresh storm guard — and a FAILED forced fetch
armed it just as hard as a successful one (30s). While the guard held, every
request served the kidless cached JWKS, so freshly-minted VALID tokens were
rejected with identical 401s; clients burned their single re-mint pointlessly
and agents retried the whole operation — minutes-long self-recovering windows
(kavosh specimen 9ee826c2: 5.5min / ~6.5min recurring; triggered by today's
kaniop/IdP restarts). The client token lifecycle was never at fault; the
"fix = payam seat" routing on that specimen is corrected by this release.

**Fixes (server):**
- Outcome-sensitive storm guard: a successful forced JWKS fetch holds 30s; a
  FAILED one holds only 2s (`FORCED_REFRESH_FAIL_INTERVAL`). One transient IdP
  blip no longer walls the rotation path.
- Paced single-flight bypass (`BYPASS_PACE` 1s, per jwks_uri, per process):
  when a kid is still missing after the guarded attempt — replica lag served a
  stale key set, or the guarded fetch failed — the request gets exactly one
  live second chance in-request instead of 30s of 401s. Storm bound evolves
  from "1 forced fetch per 30s window" to "1 forced fetch + 1 paced bypass".
- Unknown-kid terminal error now names the class ("No key found for kid: X
  (JWKS has N keys, cache age Ys) — IdP key-rotation propagation lag or bogus
  kid. The token is likely VALID: do not re-mint…") with a WARN journal, so
  ops attributes the window in minutes and clients stop re-minting.

**Hardening (client, same wire):**
- Mint journal fingerprint: every exchange logs jti + SHA-256 prefix (never
  the token) + real remaining life; a fresh token born at/below the serve
  threshold logs a loud clock-skew WARN.
- `with_token_retry`: if the re-mint returns the IDENTICAL rejected token
  (IdP grant-dedupe), the terminal `AuthDegraded` detail names the
  deterministic rejection (clock skew / revoked credential / server-side
  rotation window) and states the token lifecycle is NOT the fault. Budget-of-
  one is unchanged.

**Regression tests:** failed-forced-fetch bypass heals in-request (zero 401s);
stale-replica fetch healed by the bypass; storm bound re-anchored at 3 fetches;
identical-re-mint terminal detail names the cause.

## 0.5.12 — 2026-10-21

**Ruling: patch-class** (pin `pep = "0.5"` unchanged; consumers adopt by bump —
the new surface is additive behind the existing optional `token-provider`
feature, `PepError` remains `#[non_exhaustive]`, and no existing type, trait,
or function changes shape or semantics).

Task 4c57b9c5 (workstream ffe7f9cc, IdP decouple) — **PDT-backed roles
resolver: drop the groups-claim dependency.** Kanidm 1.11.0's service-account
claim projection is broken upstream (nghr 6c8efe55), so token `groups`
claims are demoted to optional hints: authorization data becomes PDT roles
keyed by the validated token's stable `sub` (spec of record PDT 2fea489c;
binding consumer contract thread beb8041d).

- New module `pep::roles` (feature `token-provider`): `PdtRolesClient`
  resolves `GET {base}/api/roles/{sub}` — ONE sub-keyed query returning
  both role families (workspace membership + user global role), with a
  short-TTL per-sub cache (30s default, `with_ttl` tunable, `invalidate`
  for explicit revocation).
- **Roles are opaque strings**: `PdtRoles` / `WorkspaceMembership` carry
  the PDT vocabulary verbatim; the resolver never inspects role content.
- **Empty ≠ unreachable**: 200-with-defaults (known or unknown sub, zero
  roles) is an authoritative least-privilege `Ok` — "authorize nothing",
  not an error. Only transport failure / timeout / 5xx / contract-violating
  answers are `PdtRolesError::Unreachable`, the fail-closed arm: consumers
  MUST deny on it, never fail open. A 404 from a non-conforming PDT is
  journaled and treated as least-privilege empty (deny-by-empty), since
  retrying cannot change an authoritative empty.
- **Foreign-authority guard**: an answer whose `sub` differs from the
  requested one is refused (`Unreachable`) — a misbehaving PDT can never
  bind another principal's roles.
- **No groups-claim read anywhere in the path**: the input is the validated
  JWT's `sub` alone. Wire-pinned in `tests/pdt_roles.rs` (signed JWT with
  NO groups claim authorizes from PDT roles alone; PDT-down = deny;
  200-defaults = least privilege; TTL cache single-upstream-hit; 500 and
  sub-mismatch = Unreachable; path-escape subs rejected pre-wire).

Cedar policy cutover onto this resolver is tracked separately (nghr
2e45619e); this release ships the resolution seam and pins its contract.

## 0.5.11 — 2026-10-21

**Ruling: patch-class** (pin `pep = "0.5"` unchanged; consumers adopt by bump —
the internal gate adds no public surface; `Attempt`/`with_token_retry`/
`invalidate` semantics are untouched and `PepError` remains `#[non_exhaustive]`).

Task 0b5df97e leg B3 — reconciliation of the token lifecycle against the
approved S3 TokenProvider client contract (doc 2a4e7402, review-cleared
d8c835e9: "the reflex contract is cleared for implementation"). Budget-of-one,
403-never-retried, and double-401-terminal were already pinned in 0.5.9/0.5.10;
this release closes the two deltas the reconciliation found:

- **Single-flight mint (S3 acceptance case: an N-way concurrent 401 storm
  must produce exactly ONE IdP exchange).** All exchanges now take a mint
  gate and re-check the cache after acquiring it: callers that queue behind
  an in-flight mint serve the freshly installed token instead of minting
  again. A reactive re-mint racing the proactive refresher collapses the
  same way.
- **Per-mint journaling made normative (S3 review note 1 — "make per-refresh
  journaling normative in the crate … the silent-mint was half of how
  b82a1925 hid").** The mint success line now carries audience + expires_in,
  and reactive-path exchange failures journal a WARN (previously only the
  proactive refresher warned; reactive failures surfaced to the caller
  alone, leaving ops nothing).

Storm regression pins added to `tests/token_hardening.rs`: 8-way concurrent
`get_token` on an empty cache and on a just-invalidated cache each collapse
to exactly one exchange, with every caller served the same fresh token.

## 0.5.10 — 2026-10-20

### Added

- **OWN-TOKEN ENRICHMENT COMPOSITION (nghr 9ee826c2; owner FIX ORDER payam
  8e50cbca, 2026-10-20)**: new
  `ResourceServerClient::enrich_claims_with_userinfo_own_token(provider,
  claims, issuer_url, userinfo_url_override)` (feature `token-provider`) for
  the enrichment leg of tokens the service minted ITSELF (RFC 8693
  service-account flows). On userinfo **400/401**: invalidate the provider →
  re-mint → **validate the fresh credential with a second userinfo roundtrip
  before the caller proceeds** → retry once → on a second rejection, surface
  `AuthDegraded { retryable: false }` carrying the upstream rejection body.
  Rationale: re-mint alone was proven insufficient — during the 2026-10-20
  payam write-leg outage, eight fresh ~900s tokens were rejected within ~40ms
  of mint and the SAME generation succeeded 69s later with no new mint
  (journal 711f2688: a bounded upstream validation window). A fresh-valid
  token rejected at the store leg therefore surfaces UPSTREAM-degraded
  (terminal loud), never a burned send, never silent success. 5xx/429/
  transport failures are not token rejections: no re-mint on either leg;
  they surface retryable (503-class) as before.

### Compatibility (semver ruling, checklist v2 step 3)

- **0.5.10 is PATCH-CLASS for pinned consumers** (same ruling as 0.5.8/0.5.9):
  consumers pin `pep = "0.5"` and adopt by bump. The new method is purely
  additive; `PepError` remains `#[non_exhaustive]`; the existing
  `enrich_claims_with_userinfo` (foreign-token path) is BYTE-IDENTICAL in
  behavior — its tests pass unchanged, and the old API gained no retry or
  re-mint behavior. Existing callers change nothing; services that mint
  their own tokens adopt the composition by calling the new method.

## 0.5.9 — 2026-10-19

### Added

- **PROACTIVE TOKEN REFRESH at T-90s (order payam ece49472, clause 1)**:
  `ServiceAccountTokenProvider` no longer serves a cached token whose
  remaining life is at or below `ServiceAccountTokenProvider::
  PROACTIVE_REFRESH_SECS` (90s) — the next `get_token()` exchanges instead.
  New `spawn_proactive_refresh()` runs a background task that exchanges at
  the horizon WITHOUT caller pressure, so long-idle processes always hold a
  live token. Failure posture: refresh failures log (warn) and retry after a
  5s backoff; `get_token()` still fails LOUD if the IdP stays down —
  fail-closed, never a lying success. Closes the payam v0.2.5 send-path
  outage wire at the provider layer (nghr 374803e5: activity does not
  trigger refresh, so the provider must not need activity).
  Effective lazy horizon is `exp − 210s` (120s skew/transit buffer + 90s
  proactive horizon compose).

- **UNIVERSAL 401 RETRY driver (order payam ece49472, clause 2)**:
  `with_token_retry(provider, attempt)` + `Attempt<T>` (`Served` /
  `StaleToken` / `Failed`). One driver for reads AND writes — the closure
  picks the verb. On a 401 the driver invalidates the cached token, re-mints,
  and retries EXACTLY once. Why retrying writes is safe: `StaleToken` is only
  for 401 responses, which arrive INSTEAD of execution — a 401'd request was
  never authenticated, hence never executed. 403 is authorization, not
  staleness: map it to `Attempt::Failed` so it stays terminal. Double-401 is
  terminal: `PepError::AuthDegraded { retryable: false }`. Non-401 errors
  pass through untouched, never retried.

- **REAL-EXP AUDIT fixes (order payam ece49472, clause 3; nghr 849e7528
  class)**: `InteractiveTokenProvider`'s refresh path persisted the
  `expires_in` ESTIMATE as the stored token's `expires_at`, disagreeing with
  the in-memory cache (which honors the real JWT `exp` since 1059cad). A
  restart therefore resurrected an over-lived token. The stored record now
  uses `compute_expires_at_from_jwt` — real `exp` when decodable, estimate
  only for opaque tokens. Service-account path audited: correct since 0.5.5
  (1059cad), tests present.

### Semver ruling (recorded per checklist v2)

0.5.9, NOT 0.6.0: consumers pin `pep = "0.5"`; a patch release is adopted by
a plain version bump. The new API is purely additive; the one behavior change
(never serve a token inside the T-90s horizon) is the fix itself — a token
that can die mid-request must not be handed out. `PepError` remains
`#[non_exhaustive]` (since 0.5.8); consumers must not exhaustive-match.

### Tests

`tests/token_hardening.rs` (9): T-90 lazy gate + no-churn control; proactive
refresher with no caller pressure + no-churn-when-fresh control; IdP outage
fail-loud (refresher survives, get_token errors); 401→re-mint→retry-once on a
write path (and reads take the identical path); double-401 terminal
AuthDegraded (bounded at two attempts); non-401 pass-through (no retry, no
re-mint); static-provider participation; real-exp persistence on Interactive
refresh (stored record = real exp, NOT the estimate). 181 total green,
including lib + doc suites.

### Honesty flags

- The order cites thq v0.9.2 as the live-proven reference for the T-90s
  pattern; the thq source was NOT available locally (no clone at
  /Projects/Podtan/thq, no thq crate in the trustee workspace). Implemented
  from the order's specification (T-90s horizon + background refresher +
  fail-loud posture). Pattern-parity with thq v0.9.2: UNVERIFIED — flagged
  for whoever holds the thq tree.

## 0.5.8 — 2026-10-03

### Fixed

- **FAIL-CLOSED userinfo enrichment (breaking behavior change, owner FIX ORDER
  payam a77cd19c)**: `enrich_claims_with_userinfo` no longer swallows userinfo
  failures. Previously an HTTP error from the userinfo endpoint (400/401
  invalid_token mid-flight, 5xx) was logged and converted to `Ok(())`, so
  requests proceeded with NO groups/role — Cedar scoped to zero, filtered reads
  answered 200-empty (the "lying-empty" incident class: F1, F3, 365be03f) and
  downstream 401/degraded guards never fired. The swallow is dead.

### Added

- `PepError::AuthDegraded { detail, retryable }` — the distinguishable state
  between "userinfo returned no groups" and "we could not ask the userinfo
  endpoint". `PepError::is_auth_degraded()` and `PepError::retryable()`
  classifiers for guards that must not match exhaustively.
- `status_code()` mapping: `AuthDegraded` retryable → **503 SERVICE_UNAVAILABLE**
  (reads may retry), non-retryable → **401 UNAUTHORIZED** (terminal for the
  token → deny writes).
- Regression tests (`tests/userinfo_degraded.rs`) reproducing the incident wire:
  userinfo 400 / 503 / connection-refused mid-flight each surface
  `AuthDegraded` with correct retryability; healthy-200 enrichment and the
  groups-fast-path are unchanged.

### Upgrade / adoption notes (fame, tocpi, nghr, thq, trustee-api)

- **Adopt by crate bump only** (`pep = "0.5"`): no coordinated cutover, no
  required consumer code changes to receive the honest signal. Consumers that
  propagate `Result` from `enrich_claims_with_userinfo` now get fail-closed
  semantics automatically.
- **Guard activation**: middleware should classify with
  `err.is_auth_degraded()` and map `err.retryable()` → retryable 503-class
  response vs deny. `status_code()` already encodes this mapping.
- **trustee-api note**: its enrichment call site currently absorbs errors with
  an error-grade log (auth.rs ~L526) — the signal is now *visible and
  distinguishable* there; mapping it to 503/deny responses is trustee-api's own
  follow-up bump (separate Paydar-window event, per the blast-radius ruling).
- **Semver**: `PepError` is now `#[non_exhaustive]`; exhaustive `match`es must
  add a wildcard arm. Shipped as 0.5.8 (not 0.6.0) deliberately so consumers
  pinned to `pep = "0.5"` pick it up by bump — do not skip this reasoning in
  future releases.
- Caching (JWKS 1h TTL, userinfo per-token TTL) is unchanged; the bug was the
  swallow, not the cache.

## 0.5.7 — 2026-10-03

### Fixed

- **JWKS rotation resilience** (nghr c83a8215): after an IdP rotates its signing
  keys, tokens signed by the new `kid` were rejected with `No key found for
  kid` for up to 1 hour per process (the JWKS cache TTL) — restart was the only
  cure. `validate_jwt*` now force-refreshes the JWKS (bypassing the TTL) when
  the `kid` is missing from the cached keys, and retries the lookup once before
  failing. Field case: Kanidm key rotation locked out console/dispatch on a
  trustee node until process restart.
- Storm guard on forced refreshes: rate-limited per `jwks_uri` (minimum 30s
  between forced fetches, at most one forced fetch per validation). The guard
  timestamp is recorded on attempt, so fetch failures are rate-limited too.
  The 1h cache TTL is unchanged for the normal path.

### Added

- Regression tests (`tests/jwks_rotation.rs`) with an in-process mock IdP:
  key rotation mid-flight validates without restart; forced-fetch count is
  bounded (≤1) under a storm of unknown-kid tokens.

## 0.4.4 — 2026-07-22

### Added

- `WebSessionManager::force_refresh()` — force-refreshes a session's token,
  ignoring the in-memory cache. Used by callers when JWT validation fails
  with ExpiredSignature despite the session manager's expiry estimate saying
  there's time left (clock skew between servers).

### Changed

- Default `refresh_buffer_secs` increased from 60 → 120 seconds to give more
  margin against clock skew between the application server and the IdP.

## 0.4.3 — 2026-07-22

### Added

- `WebSessionManager` now tracks `last_accessed` per session for idle-timeout
  eviction. Sessions idle for longer than `idle_timeout_secs` (default: 1 hour)
  are automatically swept.
- Amortized idle-session sweep: when session count exceeds `sweep_threshold`
  (default: 64), `get_token()` triggers a cleanup pass that evicts all idle-
  expired entries. No background task needed.
- Builder methods: `with_idle_timeout(secs)`, `with_sweep_threshold(n)`.
- `WebSessionManager::session_count()` — returns current active session count.

### Changed

- `WebSessionManager` no longer uses the `TokenStore` trait internally — it
  has its own `HashMap<String, SessionEntry>` with access-time tracking.
  `InMemoryTokenStore` is kept for `TokenStore` trait compatibility (e.g.
  `InteractiveTokenProvider`).
- `with_store()` constructor removed — session lifecycle is self-contained.
- Cookie max-age should be set by callers to match `idle_timeout_secs`, not
  the refresh token lifetime.

## 0.4.2 — 2026-07-06

### Added

- `WebSessionManager` — server-side session manager for web applications.
  Maps opaque UUID session IDs to OAuth tokens with automatic refresh.
  When `get_token()` is called and the access token is near expiry (within
  a configurable buffer), it transparently refreshes via
  `OidcClient::refresh_access_token()` and updates the stored token.
- `InMemoryTokenStore` — in-memory `TokenStore` implementation using
  `std::sync::RwLock<HashMap>`. Designed for session data that does not
  need to survive process restarts.
- `WebSessionManager::create_session()` — stores tokens from a
  `TokenResponse`, returns a UUID session ID for use as a cookie value.
- `WebSessionManager::destroy_session()` — removes a session (logout).
- `WebSessionManager::with_store()` — constructor accepting a custom
  `Arc<dyn TokenStore>` backend for pluggable persistence.

### Changed

- `compute_expires_at()` and `seconds_until_expiry()` in `token_provider`
  are now `pub(crate)` so `session_manager` can reuse them.

## 0.4.1 — 2026-07-05

### Added

- `PkceCookieManager` — stateless PKCE state manager using HMAC-SHA256 signed
  cookies. Eliminates the need for in-memory state stores in multi-instance /
  load-balanced deployments. Any instance can handle the OIDC callback without
  shared state.
- `PkceSession` — result type containing `state`, `verifier`, and a signed
  `cookie_value` for use as an HttpOnly cookie.
- Cookie payload format: `base64url(state).base64url(verifier).base64url(expiry).base64url(hmac)`.
- New dependency: `hmac = "0.12"`.

### Changed

- `oidc::pkce_cookie` module re-exported at `pep::oidc::PkceCookieManager`,
  `pep::oidc_client::PkceCookieManager`.

## 0.4.0 — 2026-06-27

### Added

- `OidcClient::refresh_access_token()` — OAuth2 refresh token grant (RFC 6749 §6)
  for obtaining new access tokens without re-authentication.
- `TokenStore` trait + `FileTokenStore` — persistent token storage abstraction
  with JSON files at `~/.{agent}/tokens/{name}.json` (0600 permissions).
- `StoredToken` struct — serializable representation of an OAuth token pair
  (access + refresh) with `is_expired()` and `can_refresh()` helpers.
- `CallbackServer` — minimal one-shot HTTP server that listens on localhost for
  the OAuth authorization code redirect, with timeout and error handling.
- `AuthorizationCode` struct — the result type from `CallbackServer::wait_for_code()`.
- `InteractiveTokenProvider` — full implementation (was a stub). Loads tokens
  from a `TokenStore`, auto-refreshes expired tokens via `refresh_access_token()`,
  and caches results in memory. Returns helpful errors guiding users to
  `trustee mcp auth <name>` when not authenticated.
- `InteractiveConfig` gains `credential_name` field (used as `TokenStore` key).
- `PepError::TokenRefreshFailed { status, detail }` — new error variant for
  refresh token failures with HTTP status and response body.
- `epoch_to_rfc3339()` and `civil_to_epoch()` date conversion helpers
  (no `chrono` dependency needed).

### Changed

- `InteractiveTokenProvider::new()` → replaced by `with_store()` which accepts
  an `Arc<dyn TokenStore>`.
- `InteractiveConfig` now has `credential_name: String` field.
- `token-provider` feature flag now also enables `io` capability in tokio
  (needed by `CallbackServer`).
