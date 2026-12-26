# Organizations in Supabase: the database contract (migrations 0004 to 0008)

This is the interface the desktop app (directly, with the person's own session) and the web gateway (through its own Postgres role) build on. Migration `0004_threatlint_organizations.sql` implements it, and the real-Postgres suite `web/tests/shared-library-orgs-rls.test.cjs` checks it. Change the three together. Section 11 is the same for `0005_threatlint_organization_data.sql` (connections and settings), which `web/tests/shared-library-org-data-rls.test.cjs` checks, section 12 for `0006_threatlint_organization_decisions.sql` (triage decisions), section 13 for `0007_threatlint_found_counts.sql` (found counts), and section 14 for `0008_threatlint_organization_model.sql` (the organization's model).

It comes after `0001_threatlint_shared_library.sql` (the shared library it replaces) and `0002_threatlint_gateway_directory.sql` (the web gateway's invitation directory, which it leaves as it is).

Examples are neutral: Acme, octocat (GitHub account 583231), alice@example.com.

## 1. Principles

- **A person is their GitHub account number** (`github_id bigint`). GitHub logins, Supabase user ids and `user_metadata` never decide access.
- **Each rule is implemented once**, as `threatlint_private.op_*(p_actor bigint, …)`. There are two thin wrapper families:
  - **Desktop:** `public.threatlint_*`, EXECUTE for `authenticated` only. The actor is `caller_github_id()`.
  - **Gateway:** `public.threatlint_gw_*`, EXECUTE for `threatlint_gateway` only. The actor is `p_actor`. Each wrapper also refuses (`forbidden`) unless `pg_has_role(session_user, 'threatlint_gateway', 'member')`, so a stray grant still can't open it to PostgREST, whose session user is `authenticator`.
- **Access is read from tables on every call.** Nothing is cached in tokens.
- **Nothing is deleted.** No function deletes a row of a table this migration creates, no foreign key cascades, and a trigger refuses `DELETE` and `TRUNCATE` on every one of them, also for the project owner in the SQL editor (`hard_delete_refused`, §2). A row ends with a status and a time (`ended_at`, `status`, `deleted_at`) and stays. The audit trail (`events`) and what every published version says, its texts, findings and files (`threatlint_report_versions`, `threatlint_findings`, `threatlint_report_files`), also refuse `UPDATE` (`append_only`), so nothing rewrites what was recorded or published. One update passes them: a version's `uploader_id` set to null with nothing else changed, only once that `auth.users` row no longer exists. It is the update the column's `on delete set null` key makes when Supabase Auth deletes the user, so deleting a user who published versions succeeds and leaves those versions otherwise as they were. Any other update of a version is refused, also one that sets `uploader_id` alone to null while the user still exists, changes it to another user, or nulls it together with any other column. The row is compared as text, not as `jsonb`, so a number of `quality`, `upload` or `local` written in another form of the same value (`1` as `1.0`) is a change too. These triggers, and the last-administrator backstop (§4), fire always (`ENABLE ALWAYS`), also with `session_replication_role = replica`. The project owner may redact a deleted report's texts by the procedure of the README (section 8), which turns the versions' and findings' triggers off and on again in one transaction. Files in Storage are not rows of these tables: replaced and unpublished files are still removed from the bucket (§9), as Storage counts their bytes.
- **The tables are in third normal form.** No column holds a list or a group that other rows or rules read (such lists are rows of their own table), and no column holds a value another column or other rows already determine: copies, counts, sums and values computed from another column (a rank from a severity, a sort key from an id) are computed when read, with an index on the expression where a query needs one. A JSON document the Workbench sends and gets back whole, which no rule, filter or quota reads inside (a report's `quality`, `upload` and `local`, a finding's `evidence`; a publish of a version again only compares the `agentId` of `local` with the one sent, §6), is one value. Deliberate exceptions, each a fact of its own moment rather than a copy kept in step: an event's columns (what was true when it happened), an invitation's `expires_at` (the expiry it was made with), an organization's `created_by` (who created it, which the creator limits and the creation request read, also after that membership ends), and `people.user_id` and a version's `uploader_id` (the Supabase user of the last sign-in, and of the version's upload). In one table two columns depend on a part of the key: `finding_decision_findings.org_id` (the decision gives it) and `.version` (the decision and the report give it). They are there for its foreign keys: a finding's own key has both, and `org_id` in both keys is what keeps a decision from naming a finding of another organization. No row of these tables ever changes, so they stay the same. One table pair is a kept count, on purpose: `upload_totals` and `upload_hours` (§4) repeat what `storage.objects` determines, because that table is Supabase's, which allows policies and triggers on it but no index ([its change of April 2025](https://supabase.com/changelog/34270-restricting-access-on-auth-storage-and-realtime-schemas-on-april-21-2025), [Storage schema](https://supabase.com/docs/guides/storage/schema/design)), and without one every upload would read every file of the project (§9).
- **No email address is stored** (0001's archived members keep the addresses 0001 stored, §4; nothing reads them). A GitHub profile name that holds an at sign is not stored as a name (§4). Desktop administrators add people by GitHub account or invite them by GitHub login, which are public. Invitations by email address are the web gateway's: it keeps them encrypted in 0002's tables, and when the invited person accepts the emailed link and signs in with GitHub, it adds that GitHub account here (§7). What members' apps read directly (organization names, GitHub logins and display names, report texts) is stored as it is: an app that reads it directly could not use a key the project or the gateway alone holds.
- **`threatlint_private` is not exposed.** Its tables have RLS on and no grants. Every function this migration creates in it, and every `public.threatlint_*` wrapper, is `security definer`, has `set search_path = pg_catalog, pg_temp` and is owned by the migration's role. The temporary schema comes last on purpose: with an empty `search_path`, PostgreSQL still searches the caller's temporary schema first for type names, so a caller's `pg_temp.text` domain would run its check as the owner.
- **Supabase grants every new public function and table to `anon`, `authenticated` and `service_role` by default.** Every grant here is therefore revoked and then granted explicitly. A closing block asserts the result.

## 2. Errors

Every refusal is raised with a message of the form `'<code>: <text>'`. Clients branch on the code, not the text.

| SQLSTATE | Codes |
|---|---|
| `42501` | `not_signed_in` (no valid GitHub caller), `not_member` (no current membership, a deleted organization, or no such organization: these are deliberately indistinguishable, also in timing: a caller without a membership is refused before any wait for the organization's row), `not_accepted`, `forbidden` (the role doesn't allow it) |
| `P0001` | `invalid`, `not_found` (an invitation, report or member inside an organization the caller is in), `conflict`, `limit`, `last_admin`, `suspended`, `removed`, `hard_delete_refused`, `append_only` |

- `removed` is reserved and not raised: a removed person has no current membership, so their calls refuse `not_member`.
- `hard_delete_refused` and `append_only` come from the triggers (§1), never from an RPC.
- The library RPCs (§6) keep 0001's `P0001` codes for the data they are given: `library_invalid_report`, `library_artifact_missing` (a declared file not in storage, or not of its declared size), `library_owner_conflict` and `library_quota_exceeded:<quota>` with 0001's quota names (`ownerReports`, `ownerBytes`, `ownerFindings`, `scopeReports`, `scopeBytes`, `scopeFindings`), and `ownerRows` and `scopeRows` for the bounds on what every version keeps (§6). Their role and state refusals use the codes above (`not_accepted`, `forbidden`, `suspended`).
- `threatlint_private.refuse(p_code text, p_text text)` raises these. It keeps 0001's signature and behaviour, because 0002's functions call it.

## 3. Identity helpers (`threatlint_private`)

- **`caller_github_id() returns bigint`.** NULL unless all of these hold:
  - `auth.jwt()->>'role' = 'authenticated'`, and `is_anonymous` is not true;
  - `auth.uid()` has exactly one `auth.identities` row;
  - that row has `provider = 'github'` and `provider_id ~ '^[1-9][0-9]{0,18}$'`.
- **`caller_github_claims() returns table(github_id bigint, login text, display_name text, fresh_at timestamptz)`**, from the same row:
  - `login` = `lower(coalesce(identity_data->>'preferred_username', identity_data->>'user_name'))`;
  - `display_name` = `coalesce(identity_data->>'full_name', identity_data->>'name')`;
  - `fresh_at` = `updated_at`: Supabase Auth rewrites `identity_data` from GitHub at every GitHub sign-in in a statement that moves `updated_at`; the identity's `last_sign_in_at` keeps its first sign-in and is not read. A token refresh moves neither.
  It reads no email.
- **Policy helpers** keep EXECUTE for `authenticated`, because Postgres checks EXECUTE for functions called inside policies:
  - `caller_github_id()` (the reports' select policy, §5);
  - `my_org_ids() returns setof text`: organizations where the caller has a **current accepted** membership and the organization is not deleted;
  - `may_read_object(name text)`, `may_upload_object(name text)`, `may_change_object(name text)`, `is_pending_object(name text)` (§9).

## 4. Tables (`threatlint_private`)

Every table here has the no-delete triggers (§1). Foreign keys never cascade.

- **`organizations`**
  - `id text pk` (`^org_[A-Za-z0-9]{1,128}$`; new ones are `'org_' ||` 32 lower-case hex);
  - `slug text unique not null`, generated once on the server from the name using the gateway's grammar: 2–48 chars, `^[a-z0-9]+(-[a-z0-9]+)*$`, not in the reserved list (`admin api app assets auth c login logout management new settings static www`). Collisions get `-2`, `-3`, …;
  - `name text not null`: 1–80 chars after trimming, no control or bidi characters;
  - `created_by bigint`, `creation_request uuid`, `unique(created_by, creation_request)`;
  - `created_at`, `suspended_at`, `deleted_at`, `deleted_by`;
  - `report_quota int`, `byte_quota bigint` (null means the defaults in `settings`).
- **`people`**: `github_id bigint pk`, `user_id uuid unique null` (→ `auth.users`, on delete set null), `login text`, `display_name text`, `login_seen_at timestamptz`, `last_org_id text null` (→ `organizations`), `created_at`. No email column, and no at sign in `display_name`: a GitHub name that holds `@`, or a character whose NFKC form holds one (U+FF20, U+FE6B), is not stored (`person_name` answers null: the person keeps an earlier name, or has none and is shown by login), and a check refuses one, so a name with a handle (`Jane (@jane.doe)`) is dropped too.
- **`memberships`**: one row per membership, current or ended.
  - `id uuid pk`, `org_id`, `github_id`;
  - **at most one current membership** (`ended_at is null`) per `(org_id, github_id)`: a unique index on those where `ended_at is null`;
  - `role text` (`administrator | analyst | viewer`; roles are matched exactly, so `Analyst` is `invalid`);
  - `via text` (`creator | github_account | github_login | email_invitation`);
  - `invitation_id uuid null`: the login invitation a binding came from, of the same organization (`(invitation_id, org_id)` → `invitations (id, org_id)`). What the administrator typed for it is that invitation's `login`, and whose grant it is that invitation's `invited_by`; neither is copied here;
  - `pinned_login text null`: for a pin (`via 'github_account'` or `'email_invitation'`), the login the administrator's lookup returned when they added the account, shown until the person accepts;
  - `added_by bigint null`: whose grant a pin is; set for a pin only (`github_account`, `email_invitation`), null for a creator and for a binding; `added_at`, `accepted_at null`, `opened_at null` (when the person first opened it; each open is an event);
  - `ended_at null`, `ended_by bigint null`, `end_reason text null` (`removed | left | declined | revoked | dropped`), all three set together. `dropped` is an unaccepted membership that ended with the administrator who granted it (below); `revoked` an unaccepted binding an administrator revoked.
  - A creator's membership is accepted at creation.
  - An unaccepted membership is the grant of the administrator who made it, or who last set its role (a pin's `added_by`; `set_role` on a pin not accepted yet makes it theirs), or of a binding's invitation's `invited_by`: it ends (`dropped`) when that administrator is demoted, removed or leaves, and accepting it refuses `forbidden` unless they are still a current accepted administrator. The answers' `addedBy` names them likewise.
  - Only **current accepted** administrators count for `last_admin`; a pinned or bound administrator who has not accepted does not.
  - **A removal is an ended membership.** A membership that ended `removed`, `left` or `declined` blocks every login invitation for that person made at or before its `ended_at` (§8); a newer one binds. A person pinned or bound again gets a new row; the ended one stays.
- **`invitations`**: login invitations.
  - `id uuid pk`, `org_id`, `login text` (lower-case, `^(?=.{1,39}$)[a-z0-9][a-z0-9-]*(?:_[a-z0-9]+)?$`), `role`, `invited_by bigint`, `created_at`, `expires_at` (7 days);
  - `status text` (`pending | used | revoked | superseded | dropped`), `status_at` and `status_by bigint`: when and by whom it ended, both null while it is `pending` (`created_at` and `invited_by` say when and by whom it was made);
  - `unique (id, org_id)`, which a binding's `(invitation_id, org_id)` references;
  - **at most one pending invitation** per `(org_id, login)`: a unique index on those where `status = 'pending'`.
  - An invitation is **open** while it is `pending` and `expires_at > now()`. Expiry is read, not written: an expired invitation keeps `pending`, every rule treats it as closed, and no job is needed. Inviting the same login again marks the pending one (open or expired) `superseded` and inserts a new row (new inviter, role, `created_at` and expiry). Only open invitations count toward `pending_per_org`. A binding marks it `used` (the membership's `invitation_id` names it). Revoking marks it `revoked`; its inviter losing the administrator role marks it `dropped`.
- **`events`**: the audit trail, append-only. `id bigint` identity pk, `at`, `actor bigint null`, `org_id text null`, `kind text` (a fixed list), and typed columns for what the kind is about: `subject_github_id bigint null`, `membership_id uuid null`, `invitation_id uuid null`, `report_id text null`, `role text null`, `reason text null` (a short code, such as why an invitation was skipped), `count integer null`. No JSON column. Every operation below that changes something writes at least one (an invitation skipped or deferred at binding too), and reads (`members`, the library's reads, `gw_membership`, `gw_organization`) write none.
- **`settings`**: one row (`id = true`) holding limits and flags, with these defaults:

  | Setting | Default |
  |---|---|
  | `org_report_quota` | 200 |
  | `org_byte_quota` | 500 MiB |
  | `person_report_quota` | 2000 |
  | `person_byte_quota` | 2 GiB |
  | `person_history_rows` | 1,000,000 (the findings and file rows of every version one person may keep, §6) |
  | `orgs_per_creator` | 10 |
  | `orgs_per_creator_per_day` | 3 |
  | `members_per_org` | 500 |
  | `pending_per_org` | 200 |
  | `adds_per_org_per_hour` | 100 |
  | `daily_new_orgs` | 500 |
  | `daily_new_people` | 5000 |
  | `daily_upload_bytes` | 20 GiB |
  | `organizations_enabled` | true |
  | `minimum_client` | null (any): the oldest desktop version that may open organizations, `<major>.<minor>.<patch>`. The database only answers it (`minimumClient`) and refuses nothing by it. **Not enforced yet:** no client reads it so far, so setting it has no effect; the desktop will refuse to open an organization and ask for an update before organizations are turned on |

- **`organization_changes(org_id, change_group, number)`**, pk `(org_id, change_group)`: a number for each group of an organization's data: `library`, `members`, `decisions`, `trackers`, `settings`, `team` and `work`. Every function that changes such data adds one (`record_change`) as the last step of its transaction, so a number that grew says that change is committed. An event's id would not do: it is given when the event is written, so a client could miss a change that commits late. No row reads as 0. 0004 writes `library` (a publish that changes the current version, and a delete) and `members` (every change of the list of members and invitations: an addition, invitation, binding, acceptance, decline, role, removal, leaving, revocation or drop; one operation may add more than one). `members` is written with the event of the change (`log_event`), under the organization's row lock that each such operation holds. It does not count a new GitHub username or name of a member, nor an invitation that expires: the next read of the list shows those. 0005 writes `settings` (§11). The other groups are written by nothing yet.
- **`upload_totals(owner_id, org_id, objects, bytes)`**, pk `(owner_id, org_id)`, and **`upload_hours(hour, shard, bytes)`**, pk `(hour, shard)`: what the bucket holds by uploader and organization, and the bytes it took in each hour of the last two days, for the caps of §9. Three triggers on `storage.objects` (`threatlint_uploads_added`, `_changed`, `_removed`) keep them in the transaction that changes the objects, whoever changes them; they never refuse anything. `threatlint_private.recount_uploads()` counts the bucket again and corrects them: the migration runs it, and the project owner does after changing `storage.objects` with triggers off (a restore with `session_replication_role = replica`; a trigger on Supabase's table cannot be `ENABLE ALWAYS`).
- **`schema_version(version text pk, applied_at)`**: holds the row `'0004'`, and `'0005'` once that is applied; 0004 then refuses to run. `'0006'` follows with section 12, `'0007'` with section 13, and `'0008'` with section 14, after which 0005 refuses to run.
- **`archive_0001_members`, `archive_0001_reports`, `archive_0001_findings`**: 0001's library tables, moved here unchanged on the first application (§10). Nothing reads them; they keep 0001's rows.

## 5. Library tables (`public`)

These have the no-delete triggers (§1) too.

- **`threatlint_reports`**: one row per report: whose it is, which version is current, and whether it is deleted. `org_id text not null` (→ `organizations`), `id` (0001's check), `owner_github_id bigint not null`, `version` (the current version, 24 hex; → `threatlint_report_versions` by `(org_id, id, version)`, deferrable initially deferred, as the report row comes first: a transaction that runs `SET CONSTRAINTS ALL IMMEDIATE`, or sets this key immediate, cannot publish a new report in it (`23503`); PostgREST runs each call in a transaction of its own that sets no such mode, so only a direct connection, such as the gateway's own, could), `updated_at bigint` (when the current version became current: the last publish), `deleted_at`, `deleted_by bigint`; **primary key `(org_id, id)`**. The owner for "yours" and quotas is `owner_github_id`. 0001's other columns are what a version says, below; `published_at` (the first publish) is the earliest version's, computed when read. Nothing here is a count or a copy: `formats`, `has_pdf`, `has_docx` (the current version's files), `finding_count`, `severity_counts` (its findings) and `bytes` (its texts, findings and files) are computed when read. The answers still carry those 0001's answers carried (all but `bytes`, which only the quotas read), in 0001's shapes.
- **`threatlint_report_versions`**: one row per published version, `(org_id, report_id, version)` pk (→ `threatlint_reports` by `(org_id, report_id)`): what that version says, 0001's report columns `origin`, `agent_id`, `label`, `title`, `source_kind`, `source_label`, `workspace`, `created_at`, `summary`, `quality`, `conversion_note`, `upload` and `local` with 0001's checks (`source_kind` is one of `agent-review`, `scan-import`, `scanner-review`, `mcp-client-review`, `runtime-scan`, `security-scan` and `other`; 0001 had neither `runtime-scan` nor `security-scan`), and who published it first and when: `uploader_id uuid null` (→ `auth.users`, on delete set null, the one update the triggers let through, §1; it takes the place of 0001's `owner_id`) and `published_at bigint`. A report's texts are those of its current `version`. A republish adds the new version's row and keeps the earlier ones, and no row changes (`append_only`), so what an earlier version said is never rewritten.
- **`threatlint_report_files`**: one row per file of a published version: `(org_id, report_id, version, format)` pk (→ `threatlint_report_versions` by `(org_id, report_id, version)`), `format` (`md | pdf | docx`), `sha256` (64 lower-case hex), `size bigint`. A version's files are recorded at publish and must match the uploaded objects' `metadata.size`. Files of earlier versions stay as rows, and no row changes (`append_only`).
- **`threatlint_findings`**: 0001's columns plus `org_id` and `version`, less `owner_id` and `created_at` (copies of its report's, read from the report), keyed `(org_id, report_id, version, position)` (→ `threatlint_report_versions` by `(org_id, report_id, version)`). A report's findings are those of its current `version`; a republish adds the new version's rows and keeps the earlier ones, and no row changes (`append_only`). `severity_rank` and `id_key` are not columns: they are computed (`threatlint_private.severity_rank(severity)`, `threatlint_private.finding_id_key(finding_id)`, both immutable), with expression indexes where the list and sort queries need them.
- **RLS:** `select` for `authenticated` where `org_id in (select threatlint_private.my_org_ids())`, and a deleted report (a tombstone) only by its owner (`owner_github_id = caller_github_id()`); versions, findings and files only of a live report's current version. Reads normally go through the RPCs, which answer tombstones only as `deleted` ids.

## 6. Desktop RPCs (`public`, EXECUTE `authenticated`)

Every RPC raises `not_signed_in` when `caller_github_id()` is NULL. Arguments are named, as PostgREST calls them. "Member" means a current membership (`ended_at is null`) throughout.

**Shared shapes**
- **The organization entry:** `{ id, slug, name, role, accepted, opened, suspended, addedBy: { githubId, login } | null, addedAt, createdAt }`. `suspended` is a boolean: members read a suspended organization, and nobody publishes to it.
- **The sync answer:** `{ person: { githubId, login, name }, organizations: [entry…], canCreate, lastOrgId, minimumClient, retrySoon }`. `minimumClient` is `settings.minimum_client` (a text, or null). `canCreate` is false when a creator limit is reached or `organizations_enabled` is off. `retrySoon` is true when this sync left at least one organization for a later sign-in (§8 step 2: it was busy, or past the 50 one sync binds); it never says which. While it is true, the desktop app and the gateway sync again after a short back-off (a few seconds, growing), a few times at most, and the person's next sign-in tries again anyway.

**People and organizations**

| Function | Who | What it does |
|---|---|---|
| `threatlint_sync_me() → jsonb` | anyone signed in | Runs `op_sync_person` with the caller's claims (binding, §8), then answers the sync answer |
| `threatlint_create_organization(p_name text, p_request uuid) → jsonb` | anyone signed in | Creates the organization with the caller as an accepted administrator and answers its entry. The same `p_request` answers the same organization. Limits apply (the creator limits, where `orgs_per_creator` counts the caller's live organizations and their deleted ones that ever held a report, `daily_new_orgs`, and `daily_new_people` for a person not yet recorded), and with `organizations_enabled` off it refuses `limit` too |
| `threatlint_accept_organization(p_org text) → jsonb` | the invited person | Sets `accepted_at` and answers the entry. Refuses `forbidden` when the administrator who made the membership (`added_by`) no longer is one, and `limit` for a person not yet recorded once the day's budget of new people is spent (a pinned person may accept before any sync) |
| `threatlint_decline_organization(p_org text) → void` | the invited person | Ends the unaccepted membership (`declined`), so an older invitation never binds afterwards. An accepted membership refuses `conflict` (leave it instead) |
| `threatlint_open_organization(p_org text) → jsonb` | an accepted member | Sets `opened_at` the first time, and `people.last_org_id`; each open is an event. Refuses `not_accepted`, and `limit` for a person not yet recorded once the day's budget of new people is spent |
| `threatlint_leave_organization(p_org text) → void` | a member | Ends the membership (`left`); refuses `last_admin`. Marks the leaver's pending invitations there `dropped` and ends the unaccepted memberships they granted there (`dropped`) |
| `threatlint_delete_organization(p_org text) → void` | an administrator | Sets `deleted_at` and `deleted_by` and tombstones the organization's reports. Memberships stay as they are |

**Members and invitations** (administrators only, unless stated)

| Function | What it does |
|---|---|
| `threatlint_members(p_org text) → jsonb` | Any accepted member may call it. Answers `{ members: [{ githubId, login, name, role, via, invitedAs, invitation, addedBy, addedAt, accepted }], invitations: [{ id, login, role, invitedBy, createdAt, expiresAt }] }` for current memberships and open invitations. `invitations` is present for administrators only (others get no such key). For an **unaccepted** membership, `githubId` and `name` are null, and `login` is what the administrator chose: a binding's invitation `login`, or a pin's `pinned_login` (`invitedAs` is the same value, kept for the clients). `invitation` (an unaccepted binding's invitation id) is shown to administrators only; others get null |
| `threatlint_add_member(p_org text, p_github_id bigint, p_login text, p_name text, p_role text) → jsonb` | Pins a membership (`via 'github_account'`, `accepted_at` null, `pinned_login` = `p_login`; `p_name` is not stored). Ended memberships of that person stay. Checks `adds_per_org_per_hour` and `members_per_org` (`limit`) before it refuses `conflict` for a current member |
| `threatlint_invite(p_org text, p_login text, p_role text) → jsonb` | `p_login` must match `^(?=.{1,39}$)[a-z0-9][a-z0-9-]*(?:_[a-z0-9]+)?$` after lower-casing. Inviting a login with an open invitation supersedes it with a new one (its inviter, role, `created_at` and expiry are the new ones; §8 compares them). Counts toward the pending and hourly limits. There is no email kind |
| `threatlint_revoke_invitation(p_org text, p_invitation uuid) → void` | Marks the open invitation `revoked`, or else ends the unaccepted binding made from it (`revoked`; the member's `invitation`); `not_found` when neither is there |
| `threatlint_set_role(p_org text, p_github_id bigint, p_role text) → void` | Refuses `last_admin`. Demoting an administrator marks their pending invitations there `dropped` and ends the unaccepted memberships they granted there (`dropped`). On a pin not accepted yet it also sets `added_by` (and `added_at`) to the administrator who set the role, so the pin goes with them as their own pins do |
| `threatlint_remove_member(p_org text, p_github_id bigint) → void` | Refuses `last_admin` and ends the membership (`removed`). Marks the removed person's pending invitations there `dropped`, ends the unaccepted memberships they granted there (`dropped`), and marks the open invitations of their login there `revoked` |

`set_role` and `remove_member` find a member by GitHub number only when the membership is accepted or was pinned by number (`creator`, `github_account`, `email_invitation`): an unaccepted binding of a login invitation refuses `not_found`. An administrator revokes such a binding by its `invitation` id. A login invitation names a public GitHub account, so a binding's number reveals nothing the administrator could not look up; the rule only keeps the two ways of addressing a member apart.

**Library.** These are 0001's functions, ported with `p_org text` as the first argument. Each first requires a current **accepted** membership in a non-deleted organization (an unaccepted one refuses `not_accepted`, as `members` and `open` do), except `threatlint_stale_objects`:
- `threatlint_publish_report(p_org text, p_report jsonb, p_findings jsonb)`: `p_report` may also carry `agents`, the agent's current and retired ids (as `list_reports` takes `p.agents`), which only the comparison with a version published before reads (below) and which is not stored
- `threatlint_delete_report(p_org text, p_id text)`
- `threatlint_my_versions(p_org text)`: the caller's own reports there, `{ "<report id>": "<version>" | "deleted" }`
- `threatlint_id_taken(p_org text, p_id text)`
- `threatlint_list_reports(p_org text, p jsonb default '{}')`: `p` is 0003's (`q`, `source`, `agent`, `agents`, `mine`, `limit`, `offset`): `agents`, when an array, lists every stored id of one agent (its current id and its retired ids) and replaces `agent`
- `threatlint_list_findings(p_org text, p jsonb default '{}')`; with 0007 each item also has `found_count` (§13)
- `threatlint_facets(p_org text)`
- `threatlint_get_report(p_org text, p_id text)`
- `threatlint_stale_objects(p_org text, p_limit integer default 1000)`: needs no membership. It lists only the caller's own objects (`owner_id = auth.uid()`) under `<p_org>/` that are not published files and were last written more than an hour ago, as the storage policies let an uploader see and delete them (§9): an uploader removed from the organization, or whose organization was deleted, finds their stranded files there. It never lists anyone else's object, and answers `[]` for an organization where the caller has none.
- `threatlint_organization_state(p_org text)`: `{ role, suspended, name, minimumClient, changes: { library, members, decisions, trackers, settings, team, work } }`. What a client asks every minute, and before it sends work it kept. `changes` holds the numbers of `organization_changes` (§4); a client reads again only the groups whose number changed
- `threatlint_metric_reports(p_org text, p_after text default null)`: `{ change, reports: [{ id, version, agent_id, label, source_kind, workspace, created_at }], next }`, the live reports by `id` (byte order), 5,000 a page. `next` is the `p_after` of the next page, null on the last. `change` is the `library` number: a client that reads several pages starts again when it differs between them
- `threatlint_metric_facts(p_org text, p_reports jsonb)`: `p_reports` is `[{ id, version }]`, 1 to 5,000 of them (else `invalid`). `{ reports: [{ id, version, findings: [{ finding_id, title, severity, confidence, disposition, rule, cwe, fingerprint, has_evidence }] }], left: [id] }`, and with 0007 `finding_key` in each finding (§13): whole reports in the order asked for, until the next one would take the answer past 5,000 findings; `left` names that one and the rest, to ask for again. A version that is no longer the current one of a live report is in neither list. It answers no finding's text and no evidence

The last three write no event.

Ported from 0001 unchanged: validation, the per-publisher advisory lock, the timeouts, tombstones and the answer shapes (with the removed columns computed, §5). What changes:
- **Publishing** needs the administrator or analyst role and an organization that isn't suspended. It records the version's texts in `threatlint_report_versions`, its files in `threatlint_report_files` (sha256 and size, matching the uploaded objects' `metadata.size`) and its findings under the new `version`, keeping the earlier versions' rows, and points the report at it (`version`, `updated_at`). It checks the organization's and the person's quotas over current versions. The person's count their live reports (`owner_github_id`) in every organization but those **someone else** created in which they may not delete reports (`cannot_delete_in`: they left, were removed or are a viewer now): a report there is that organization's. In an organization they created themselves their reports always count: after they left it, and, for those that were live when it was deleted, also then. Otherwise one person could fill an organization, leave or delete it, and begin again. The refusals of these quotas say so, as nobody but the project owner (by raising the person's quota) can make room for the reports of a deleted organization. A report's bytes are those `library-model.cjs` `reportCost` counts, as the web gateway's own library does: its files' sizes and the UTF-8 bytes of its title, label, source label, workspace, summary, conversion note, quality and upload, and of each finding's id, title, disposition, rule, CWE, scanner, location, fingerprint, body and evidence (jsonb as text).
- **What every version keeps is bounded**, as nothing published is ever deleted and an earlier version counts toward no quota: a person's rows, live and deleted, of every version, at most ten times `person_report_quota` reports and `person_history_rows` finding and file rows, and the texts of every version and of its findings at most ten times `person_byte_quota` (`library_quota_exceeded:ownerRows`, exact under the publish lock); the texts of every version of an organization's reports and of their findings at most ten times its byte quota (`library_quota_exceeded:scopeRows`, approximate as its other quotas), and one person's share of it, the texts of every version of their reports there, live and deleted, and of their findings, at most twice its byte quota, a fifth (`library_quota_exceeded:scopeRows` too, exact under the publish lock). Nothing frees these bounds: deleting a report keeps its versions, and a member removed keeps their share. The share keeps any one member, a hostile one or one whose GitHub account was taken over, from filling what the organization keeps and so stopping every other member publishing there; it takes five members' shares to fill it. Only the project owner frees them: a person's by raising `person_report_quota`, `person_history_rows` or `person_byte_quota`, an organization's by raising its `byte_quota` (which raises the share too), and the byte bounds also by redacting deleted reports (README, section 8), which keeps their rows. These bounds measure what is stored: every text and jsonb column of a version's row (its ids, `title`, `label`, `source_label`, `workspace`, `summary`, `conversion_note`, `quality`, `upload`, `local`, and every other) and of its findings' rows (their ids, texts and `evidence`), each at its stored size (`pg_column_size`, compressed or not), which the database reads without fetching or converting a text, so no publish reads every version's texts. A publish takes the person's publish lock before the organization's row (after the unlocked `not_member` check of §2) and measures the person's earlier versions in between, so a membership change, which waits for the organization's row, never waits for that measure; nothing that holds an organization's row waits for a publish lock, so the two never wait for each other in a cycle. The quotas over current versions keep `library-model.cjs` `reportTextBytes`' measure (`report_totals`). Every version not published before adds its texts, with or without findings, and is checked against each of these byte bounds once it is written (a publish that would go past one is refused, and writes nothing). A version published before adds nothing, as it was counted when first published, and is not refused for these bounds.
- **A version published before** (a report changed back to it) keeps its rows: the publish must carry exactly its texts (every column of its `threatlint_report_versions` row but `origin`, `uploader_id` and `published_at`, which say who published it first, where and when), files (format, sha256, size) and findings (every column, by position), and writes none of them again; it only points the report at that version again (`version`, `updated_at`). Anything else, a finding more or fewer included, is `library_invalid_report` (publish it as a new version). Files are compared as recorded (format, sha256, size): the database cannot read a file's bytes, and the sha256 is the uploader's own, at a first publish as at a change back. A change back points again at the object in storage then, which only the report's owner (its uploader) can have written: once a report moves on from a version, its files are no longer published, and the owner may replace or remove them (§9), as the Workbench removes a replaced version's files. One exception, for an agent renamed since: the Workbench hashes a version's agent id as the agent's first retired id, so after a rename it sends the same version under the current id. The version's `agent_id`, and the `agentId` of its `local` (the Workbench's `{ sessionId, agentId, timestamp }`), each match the one sent when they are equal, or when the stored id and the sent id are both strings of `p_report.agents`. The stored row keeps the ids it was first published with; nothing is rewritten. Only the string elements of `agents` count; without `agents`, or with one that is not an array, the comparison is exact. A `local` `agentId` sent but not stored, or stored but not sent, never matches, nor does one that is not a string unless it is equal. Every other key of `local` is compared exactly. A new version stores the agent ids it is sent with.
- **Deleting** sets the tombstone (`deleted_at`, `deleted_by`) and changes nothing else: every version's texts, findings and file rows stay as they were published, and so does the time of its last publish (`updated_at`). (0001 cleared the label, source label, workspace and agent, and removed the findings, summary and other texts; 0004 keeps them, as nothing is deleted. A deleted report is answered only as a deleted id, so no answer shows them.) The project owner may redact a deleted report's texts (README, section 8). A report belongs to its organization: any current accepted administrator or analyst deletes it, whoever published it; a viewer deletes none, their own included (`forbidden`, whatever the id); nobody without an accepted membership does. Who may delete is decided once the organization's row is held, so a removal that commits while the call waits refuses it. The tombstone makes the files pending: their uploader removes them from the bucket (§9), also after leaving. It answers `{ id, version, formats: { md, pdf, docx } }`, or null for a report that is missing or deleted.
- **Numbers** in `p_report` (`createdAt`, `artifacts.<format>.size`) may be written with a zero fraction (`90.0`); other fractions are `library_invalid_report`. `p_report.artifacts` keeps its 0001 shape; it is stored as rows of `threatlint_report_files`.

## 7. Gateway RPCs (`public`, EXECUTE `threatlint_gateway` only)

Each one takes `p_actor bigint` as its first argument (the verified GitHub number), refuses a value that isn't positive (or is null) with `not_signed_in`, and does exactly what its desktop twin does:
- `threatlint_gw_sync_person(p_actor, p_login text, p_name text, p_fresh_at timestamptz)`: the gateway passes the **current** login from GitHub's API. No email.
- `threatlint_gw_create_organization`, `threatlint_gw_accept_organization`, `threatlint_gw_decline_organization`, `threatlint_gw_open_organization`, `threatlint_gw_leave_organization`, `threatlint_gw_delete_organization`
- `threatlint_gw_members`, `threatlint_gw_invite`, `threatlint_gw_revoke_invitation`, `threatlint_gw_set_role`, `threatlint_gw_remove_member`
- `threatlint_gw_organization_state(p_actor, p_org)`, `threatlint_gw_metric_reports(p_actor, p_org, p_after default null)`, `threatlint_gw_metric_facts(p_actor, p_org, p_reports)`
- `threatlint_gw_add_member(p_actor, p_org, p_github_id, p_login, p_name, p_role, p_via text default 'github_account', p_invited_at timestamptz default null)`: as its twin, and `p_via` may also be `'email_invitation'`, which needs `p_invited_at`, the time the emailed invitation was made (0002's `created_at`; not in the future), and is the only way that takes one (else `invalid`). As a login invitation (§8), an emailed one made at or before a membership of that person ended `removed`, `left` or `declined` there is refused `forbidden`: a new invitation is needed. That is how an emailed invitation (0002's directory) ends here: when the invited person accepts the link and signs in with GitHub, the gateway adds their account on behalf of the administrator who sent it (`p_actor` = that administrator, who must still be a current accepted administrator: else `forbidden`, or `not_member` once they have no current membership), then accepts it as the person (`threatlint_gw_accept_organization`). The email address never reaches these tables.

Two are gateway-only:
- `threatlint_gw_membership(p_actor bigint, p_org text) → jsonb | null`: `{ role, accepted, slug, name, suspended }` for a current membership in a non-deleted organization, else null. It never raises for a non-member.
- `threatlint_gw_organization(p_id text default null, p_slug text default null) → jsonb | null`: `{ id, slug, name, createdAt, suspended, deleted }`. Given both, both must name the same organization (else null); given neither, null. This replaces the gateway's company registry.

## 8. Binding (`op_sync_person`)

`op_sync_person(p_actor, p_user_id uuid null, p_login, p_name, p_fresh_at)` runs in one transaction. It never waits for an organization, so nobody can hold up someone else's sign-in by keeping an organization busy (a publish holds its row for the whole publish). What it leaves for later, it says (`retrySoon`).

1. **Check the login.** The login counts only when it is current: it is ignored when the person's own recorded login is another one seen after `p_fresh_at`, or another person holds it with a `login_seen_at` after `p_fresh_at`. Syncs that claim the same login take a lock of that login in turn, so each checks what the one before it wrote. A stale identity never takes a login back from its fresh holder.
2. **Lock the organizations, then the invitations.** An invitation is a candidate when **all** of these hold:
   - it is open (`pending`, not expired);
   - its `login` is the current login;
   - `created_at <= p_fresh_at`;
   - its inviter is **currently an accepted administrator** of the organization;
   - no membership of (organization, caller) ended `removed`, `left` or `declined` at or after its `created_at`;
   - the organization isn't deleted, and has fewer than `members_per_org` current members or the caller is one of them.

   This is read without locks. A matching invitation that fails one of the last three is skipped and recorded in `events` (at most 50 a sync). The organizations of the candidates are then locked in id order, `for update skip locked`, **at most 50 locked** (as every membership change locks the organization first). The 50 count only organizations actually locked: an organization another transaction holds (a publish, a membership change, another sync) is skipped and takes no other's place, and an invitation that cannot bind takes none either. An organization skipped, or past the 50, is **left for a later sign-in**: none of its invitations is read, bound or used, an `invitation_deferred` event is written (for the first 50; `person_synced` records how many) and the answer says `retrySoon`. Then the matching invitations of the locked organizations are locked (`for update`, never `skip locked`) and checked again under the lock: one that fails a condition now is skipped and recorded.
3. **Create memberships.** Insert one per organization where the caller has no current membership (`via 'github_login'`, `invitation_id`, `added_by` null: the grant is the invitation's inviter's, `accepted_at` null), while the organization has fewer than `members_per_org` (else the invitation is skipped and recorded). When several invitations of one organization match **this sign-in**, the **least-privileged** role wins. The rule holds within one sign-in only: any sign-in after one that left the organization for later binds the least-privileged role of those it matches then, and the person's later sign-ins mark the others `used` without changing the role. Ended memberships stay.
4. **Finish.** Mark the used invitations `used`, lock the people rows it writes (the person's, the login's stale holder's and the Supabase user's former person's) in `github_id` order, as `delete_organization` locks the rows it changes, so two such writers never wait for each other in a cycle. Record the person (within `daily_new_people`, else `limit`, which undoes the whole sync), update them (the login moves from its stale holder, `login_seen_at` only forward, and a login of their own seen after `p_fresh_at` is kept) and write events.

The day's budget of new people is checked under one project-wide lock, held to the end of the transaction. Every operation that records a person (sync, create, accept, open) takes it last, after its organization locks and anything else it may wait for, so one new person whose call waits never holds up the others.

## 9. Storage (bucket `threatlint-reports`)

Object names are `<org_id>/<report_id>/<version 24 hex>/report.<md|pdf|docx>`. The bucket keeps 0001's 32 MiB file limit and three MIME types. Objects 0001 stored (named `<user id>/…`) stay in the bucket; no policy reaches them and no cap counts them.

Each operation has a permissive policy for `authenticated` and a **restrictive** one of the same condition for objects of this bucket (`bucket_id is distinct from 'threatlint-reports' or …`), and `anon` has a restrictive policy that reaches no object of the bucket. Postgres ORs permissive policies, so a policy added to `storage.objects` later (for another bucket, or a Dashboard template without a bucket filter) still cannot open this bucket.

| Policy | Allowed when |
|---|---|
| **Select** | An accepted member of segment 1 (tested once per statement against `my_org_ids()`) and `may_read_object(name)`: the object is a file of the current version of a live report there (`threatlint_report_files`), or the caller's own upload. Or the caller's own object (`owner_id = auth.uid()::text`) with `is_pending_object(name)` (a well-formed name that is not a published file; it takes no lock): an uploader sees, and so may delete, their own files that are not published, also once removed or once the organization is deleted |
| **Insert** | `owner_id = auth.uid()::text` and `may_upload_object(name)`: an accepted administrator or analyst in segment 1; the organization isn't suspended; the report id isn't owned by another person in that organization; under the caps below; no custom `user_metadata` |
| **Update** | `owner_id = auth.uid()::text`, `may_change_object(name)` (a well-formed name that is not a file of the current version of a live report), and the new row passes `may_upload_object` |
| **Delete** | `owner_id = auth.uid()::text`, plus `may_change_object(name)` |

The caps of `may_upload_object` count only well-formed names (`<org_id>/…`):
- **The uploader's**, bucket-wide by `owner_id`: fewer than 3 objects per report of `person_report_quota` plus 100, and fewer bytes than `person_byte_quota` and a sixteenth. Every object of theirs counts but the published files of organizations someone else created in which they may not delete reports: they left, were removed or are a viewer now (as the person's quota, §6).
- **The organization's**: the live reports of **other** people (their current files' count and sizes) plus the uploader's own objects under the organization's prefix, under the organization's quotas likewise. Another member's pending or replaced files never count, so nobody can fill an organization with files the others can neither see nor delete.
- **The day's**: the bytes of the bucket's objects created or replaced in the last day (and still there) stay under `daily_upload_bytes`; an organization stops at three quarters of it unless the project owner **raised** its `report_quota` or `byte_quota` above the settings default and **lowered neither** below it, so the organizations the owner trusts keep a quarter that the others cannot spend. A quota the owner lowered (to throttle an organization) keeps it in the three quarters whatever the other one is; a quota equal to the default changes nothing. It compares with the defaults as they are now: lowering a default below a quota the owner set makes that quota a raised one, so lower a throttled organization's quota with it. It measures stored bytes, not traffic. The last day is counted in whole hours, the one it began in included, so it is up to an hour longer and never shorter.

The uploader's and the day's are read from `upload_totals` and `upload_hours` (§4), so an upload costs the same however many files the uploader, the organization or the project has. Only at the uploader's cap are their files of organizations in which they may not delete looked up, by name.

`may_change_object` **tries** the uploader's publish lock in share mode (a publish holds it exclusively) and never waits for it. While a publish of that uploader is in progress, a replacement or delete of their file is refused at once (an upsert with `42501`; an update or delete changes nothing) and is tried again later, except an upsert of a file that publish has already checked: the publish holds that object's row (`FOR SHARE`) to its end, and an upsert locks the existing row before its policy runs, so it waits until the publish ends, and is then refused (`42501`) as a published file, or goes ahead if the publish was refused and rolled back (the publish never waits for it, so there is no deadlock); otherwise the change holds the lock to its end, and a publish waits for it and then checks the file as committed. Waiting would deadlock: Storage may lock the object row before the policy runs (an upsert locks the existing row first), while a publish holds the lock and waits for that row. Reads (`is_pending_object`) take no lock.

## 10. Migration 0004 behaviour

- **Run as the project owner** (`postgres`), in one transaction (the SQL editor does; with psql, `--single-transaction -v ON_ERROR_STOP=1`). It is **idempotent**: applying it twice changes nothing. A project that took an earlier text of 0004 ends as a fresh one: what that text lacked (columns, tables, the checks of usernames and of `source_kind`) is added or replaced.
- **It refuses to run once 0005 is recorded** in `schema_version`, in its first statement: it revokes every grant on the `threatlint_*` functions and asserts an exact list, which would undo 0005.
- **Preconditions:** a Supabase project (the `auth` and `storage` schemas, `auth.identities`, the roles `anon`, `authenticated` and `service_role`), run as a role that bypasses row level security, and 0001 and 0002 applied (0002's `public.threatlint_invitations` exists). The `supabase_realtime` publication, when it exists, is neither `FOR ALL TABLES` nor `FOR TABLES IN SCHEMA` `public` or `threatlint_private`: such a publication publishes every table of 0004 and 0002 and cannot leave one out, so the closing assertion (below) could never pass. 0004 refuses it in its first statement, before any change, with a message naming the publication and what to do (take the schema out, or create the publication again, and add back one by one the tables Realtime streams). Of tables added one by one, 0001's three are taken out on first application (below); any other table of 0002 or 0004 added one by one fails the closing assertion, which names it, and nothing changes. 0003 (the report list's agent aliases) is not required: it only replaced 0001's report list, which 0004 drops, and 0004's own list takes its `agents`.
- **On first application** it keeps 0001's library: it moves `public.threatlint_members`, `public.threatlint_reports` and `public.threatlint_findings` into `threatlint_private` as `archive_0001_members`, `archive_0001_reports` and `archive_0001_findings` (rows unchanged, RLS on, no grants, the no-delete triggers; their foreign keys to `auth.users` are dropped and the one between them no longer cascades, so deleting a Supabase user never reaches them), takes any of them the project owner added to the `supabase_realtime` publication one by one (`pg_publication_rel`) out of it first, and leaves 0001's files in the bucket. Organizations start empty: nothing of 0001 is carried into them. Then it drops 0001's storage policies (by their exact names), RPCs and helpers, except `threatlint_private.refuse(text, text)`, which it replaces with the same signature and behaviour.
- **On every application** it drops 0001's storage policies, RPCs and helpers again, so a 0001 applied over it statement by statement (past its own refusal) leaves nothing of 0001's rules behind once 0004 is applied again. A table such a run created again is left as it is.
- **It leaves 0002 as it is:** its tables, functions, triggers and grants. 0002 can be applied again after 0004 and still works.
- **0001 and 0003 gain a first statement** that raises when `threatlint_private.schema_version` holds `'0004'`, so neither can be re-applied over 0004 (0001 would bring back its tables and storage policies, 0003 a report list over tables 0004 replaced).
- **It creates the role `threatlint_gateway NOLOGIN`** when missing. The owner later gives it LOGIN and a password; see the README.
- **A closing DO block asserts:**
  - no API role has USAGE on `threatlint_private`;
  - `anon` can execute no `threatlint` function;
  - `authenticated` can execute exactly the desktop wrappers and the policy helpers;
  - `threatlint_gateway` can execute exactly the gateway wrappers;
  - `service_role` can execute exactly 0002's `public.threatlint_gateway_*` functions and none of 0004's;
  - (the project owner's optional Before User Created hook, `public.threatlint_before_user_created`, README step 6, is left out of the revokes and of these function assertions: Supabase Auth calls it, and it keeps the grants and settings the owner gave it);
  - no API role holds a write grant on a `threatlint_` table, nor any grant on a table of `threatlint_private`, a column grant included (one another role made keeps the migration failing until it is revoked);
  - no `threatlint_` table is in the `supabase_realtime` publication (when it exists);
  - every function 0004 creates in `threatlint_private`, and every `public.threatlint_*` wrapper of 0004, is `security definer` with `search_path = pg_catalog, pg_temp` and owned by the migration's role (0002's functions keep their own settings);
  - every table 0004 creates (and the archive tables) has row level security on and both no-delete triggers, `events`, `threatlint_report_versions`, `threatlint_findings` and `threatlint_report_files` also their `append_only` trigger, and `memberships` its last-administrator trigger, each enabled always;
  - no foreign key of those tables cascades;
  - the three triggers on `storage.objects` that count uploads are there and enabled;
  - the policies on `storage.objects` that name the bucket are exactly 0004's nine (four permissive, five restrictive).

## 11. Connections and settings (migration 0005)

What an organization has configured: its connections to code hosts, trackers, scanners, model providers and records, with their saved secrets, and its settings. Every accepted member reads all of it but the secrets; only administrators change it. Everything of §1 and §2 holds here too. Where this section says "the usual refusals", they are `not_signed_in`, `not_member` and `not_accepted`.

### Tables (`threatlint_private`)

All have row level security, no grants and the no-delete triggers; the ones marked append-only refuse `UPDATE` too.

- **`integrations`**: `id uuid pk` (chosen by the client, as a secret is sealed to it before it is saved), `org_id`, `provider`, `revision int` (the current one), `is_default`, `created_by`, `created_at`, `deleted_at`, `deleted_by`. At most one live default per organization and provider. The provider never changes. Its kind (`tracker | source | scanner | model | records`) is not stored: the provider determines it (`integration_provider`).
- **`integration_revisions(integration_id, revision, name, enabled, moved, changed_by, changed_at)`** and **`integration_fields(integration_id, revision, name, value)`**, append-only: each save is a whole new revision. `moved` says that an address field (below) differs from the revision before. The fields are those the provider has; the table itself refuses the name of a secret, in any case. A value is 1 byte to 8 KiB. A `baseUrl`, `instance` or `repositoryUrl` starts with `https://` or `http://`. An address in any field holds no username or password.
- **`integration_secrets`**: a row for each secret ever saved: `name`, `ciphertext`, `set_by`, `set_at`, `ended_at`, `ended_by`, `end_reason` (`replaced | destination | removed`). A secret that ends loses its ciphertext and keeps its row. Deleting the organization ends all of them (`removed`), by a trigger on `organizations`: nobody could do it afterwards. The trigger refuses `deleted_at` without `deleted_by` while there are any.
- **`integration_secret_receipts(secret_id, github_id, received_at)`**, append-only: the first time a person's own computer received a secret (the desktop entrance of `use_integration`; the web gateway keeps secrets on its server and leaves none). `received_secrets` answers it for the people who left or are viewers now.
- **`organization_settings(id, org_id, name, value, set_by, set_at)`** and **`organization_setting_items(setting_id, item)`**, append-only: the newest row of a name is the setting; one without a value or items is cleared. Items are the texts of `allowed_models`, the only list.
- **`events`** gains `integration_id uuid null` and the kinds `integration_saved` (`count` is the revision), `integration_default_set`, `integration_default_cleared`, `integration_removed`, `integration_secret_set` and `integration_secret_ended` (`reason` is the secret's name), `credential_used` (`reason` is the purpose) and `setting_set` (`reason` is the setting's name).
- **`settings`** gains three limits: `integrations_per_org` (50), `config_changes_per_org_per_day` (200: saves, defaults, removals and settings) and `changes_per_group` (100,000 for an organization's `settings` number).

### Secrets

- The database accepts only a **sealed** secret: `v1:<8 hex>:<base64>`, the format of `web/lib/organization-records/codec.cjs`. It holds no key and cannot check more than the form.
- A secret is **bound** to its organization, connection, provider, kind and name, and to the fields that say where it is sent and as whom. `web/lib/organization-data/integration-providers.cjs` is the list; `threatlint_private.integration_provider(p_provider)` is the database's copy (the kind, all fields, the address fields and the fields of each secret). 0008 has its current form (§14), and the suite of 0008 compares the two. A save that changes one of those fields without a new secret **ends the saved secret** (`destination`).
- No answer, event or refusal holds a ciphertext but the answer of `use_integration`.
- For the desktop app, the key is in one place: the Edge Function `threatlint-credentials` (`functions/threatlint-credentials/`), as the project secret `THREATLINT_CREDENTIALS_KEY`. It decides nothing about people. It asks this database with the caller's own sign-in: `organization_state` before it seals (administrators, not while suspended) and `use_integration` to open, whose refusals it passes on. A computer sends it what was typed and saves the sealed answer itself; what it opens goes to the computer of the person who may use it, so a receipt is written.

| Action | Body | Answer |
|---|---|---|
| `status` | `{ action }` | `{ ready: true }` |
| `seal` | `{ action, organization, integration, provider, fields, secrets: { <name>: <typed> } }` | `{ secrets: { <name>: <sealed> } }` |
| `open` | `{ action, organization, integration, purpose }` | the answer of `use_integration`, its secrets opened |

  Its own refusals have the form of the database's: `not_configured` (503, no key), `unreadable` (409, a secret that this key and binding do not open) and `unavailable` (503).

### Functions

Desktop wrappers are named below; the web gateway has the same as `threatlint_gw_*` with `p_actor` first.

- **`threatlint_integrations(p_org)`** → `{ change, memberSince, integrations: [entry] }`, by name. `change` is the `settings` number; `memberSince` is when the caller accepted. An **entry** is `{ id, provider, kind, name, enabled, isDefault, revision, fields: { <name>: <text> }, secrets: { <name>: { setBy, setAt } }, createdBy, createdAt, changedBy, changedAt, destinationChangedBy, destinationChangedAt }`. A person is `{ githubId, login }`. The last two are of the newest `moved` revision, null without one: a changed account (a username, an app id, a sign-in type) ends a secret but is no new destination. A client tells members of a connection by `createdBy` and `createdAt` until it was moved.
- **`threatlint_save_integration(p_org, p_integration, p_revision, p_connection, p_secrets = null)`** → entry. `p_connection` is exactly `{ provider, name, enabled, isDefault, fields }`, with no field the provider does not have; `p_secrets` is `{ <name>: <sealed> }` for the ones that change. `p_revision` is the revision it started from, 0 for a new connection. A stale one is `conflict: @login changed this connection after you opened it`. A connection that is off is never the default.
- **`threatlint_remove_integration(p_org, p_integration)`** → `{ id }`. It ends the secrets. It is allowed while the organization is suspended and past every limit, so a secret can always be withdrawn.
- **`threatlint_set_default_integration(p_org, p_integration)`** → entry. Nothing changes when it already is the default.
- **`threatlint_integration_history(p_org, p_integration)`** → `{ id, provider, name, entries }`, the newest 200 first, also after a removal. An entry is `{ at, by, kind }` and: for `saved`, `revision` and `changes: [{ field, from, to }]` (`name` and `enabled` among them); for `secret_set`, `secret` and `replaced`; for `secret_ended`, `secret` and `reason`; nothing more for `default_set`, `default_cleared` and `removed`.
- **`threatlint_use_integration(p_org, p_integration, p_purpose)`** → `{ id, provider, kind, name, revision, fields, secrets: { <name>: <sealed> } }`, for administrators and analysts; a viewer is `forbidden`. A connection that is off answers only the purpose `test`, for which the credential service opens it to an administrator alone. It writes `credential_used` at most once an hour for each person and connection, and the receipts.
- **`threatlint_received_secrets(p_org)`** → `{ people: [{ person, role, endedAt, secrets: [{ integration, name, provider, secret, receivedAt }] }] }`, for administrators, also while the organization is suspended: the people who may no longer use a connection, and the secrets their computers received that are still in use. `role` is `viewer` for a member who is one now, null for someone who is no longer an accepted member; `endedAt` is when they left or were made a viewer, whichever is later. A secret leaves the list when it is replaced or removed, and a person when they are an analyst or administrator again.
- **`threatlint_organization_settings(p_org)`** → `{ change, settings: { <name>: { id, value, setBy, setAt } } }`: the settings ever set, `value` null for a cleared one.
- **`threatlint_set_setting(p_org, p_name, p_value, p_from = null)`** → the setting's entry. `p_value` null clears it. `p_from` is the `id` it started from, null when it was never set; a stale one is a `conflict`. Names (`threatlint_private.organization_setting_names()`): `scan_model`, `general_model`, `allowed_models`, `aws_start_url`, `aws_sso_region`, `aws_region`, `aws_account_id`, `aws_role`, `sso_url`, `report_footer`, `email_domain`, `secret_validation`. The database checks the size and the type; what a value means is the Workbench's to check. Threatlint releases from 0008 on call neither of these two functions: the saved rows stay and are not used.

Besides the usual refusals: a change by anyone but an administrator is `forbidden`; `suspended` for every change but a removal, and for a use; `limit` past one of the three limits; `invalid` for anything not as above; `not_found` for a connection of another organization, a removed one or none (the three alike).

### Behaviour of the migration

It refuses to run without 0004 and records `'0005'`. It can be applied again until 0008 is recorded, which replaces functions of it: then it refuses in its first statement. The owner's limits stay. 0004 can no longer be applied after it. Its closing block asserts the grants, function settings, row level security, triggers and foreign keys of what it creates, and that none of its tables is in the `supabase_realtime` publication.

## 12. Triage decisions (migration 0006)

What the administrators and analysts of an organization decided about the findings of its reports: TRUE POSITIVE, FALSE POSITIVE or REMEDIATED, who and when, and on what evidence. Every accepted member reads all of it. Everything of §1 and §2 holds here too, and "the usual refusals" are those of §11.

A decision is a row that is only added. The newest one of a finding is its current decision, computed when it is read.

### Which finding is the same

A decision is recorded about one finding of one published version of a report: `(org_id, report_id, version, position)`. It applies to a finding of the report's **current** version only if

- the organization and the report's id are the same, and
- every published field of the two is the same: finding id, fingerprint, title, severity, confidence, disposition, unverified, rule, CWE, scanner, location, evidence and body. Only its place in the report may differ.

`threatlint_private.finding_words`, a digest of all of them, is the only place that says so. Two reports never share a decision, not even two reports on the same repository: nothing in a published report shows which repository and which revision it was made from. Its workspace is a name that two repositories can have, and the fingerprint is made of the reviewer, the finding id, the title and the evidence, so different weaknesses can have the same one. When it is not sure, findings are kept apart, because a decision on the wrong one would hide a vulnerability. The price:

- The same weakness in two reports, or found again by a new review, has to be decided again.
- A version that words a finding differently, moves it to another line or rates it differently shows it undecided. The earlier decision stays in the tables, and applies again if a version says exactly the same again.
- Two findings of one version that are the same word for word share their decisions.
- A decision is about what the report says, not about the code as it is today: a weakness that came back in the code shows only in a new report.

On a computer, the Workbench finds the row of a finding by the report's id, the finding id and the fingerprint. If several rows match and their decisions differ, it shows each different history with the number of findings that have it, and a decision is recorded for the findings of the one the person chose. A working copy of another version than the current one shows none, and nothing can be decided on it.

When the project cannot be read, the evidence pages still show what the computer holds, with the last known decisions and their time, or a sentence that they could not be read: never as undecided. Metrics counts without the decisions and says so. Nothing is recorded, and an MCP tool whose answer states a decision refuses.

A client says with `from` which decision it read. The Workbench never fills it in: a review that names none counts as made without seeing one.

### What is stored as it is

Reasons, claims and quotes may hold source code. They are stored as they are, like the findings and texts of the reports they are about (§1): members' apps read them directly, and could not use a key that the project or the gateway alone holds. They have the same protection: no grants, row level security, and functions that answer accepted members only. Encrypting them would need a key that every member's computer gets, for the reports too.

### Tables (`threatlint_private`)

All have row level security, no grants, and triggers that refuse `DELETE`, `TRUNCATE` and `UPDATE`.

- **`finding_decisions`**: `id bigint pk`, `org_id`, `disposition`, `reason`, `safe_behavior` (never empty for a FALSE POSITIVE), `decided_by` (a GitHub number), `decided_at` (the database's clock), `bytes` (what it counts toward the limits: the decision as `jsonb` writes it, and 512 for each row it may add to these tables, where a finding counts as two: its own and its digest's). The ids of one finding's decisions go up in the order they were made.
- **`finding_decision_findings(decision_id, org_id, report_id, version, position)`**: the findings it is about, as the version that was current then says them.
- **`finding_decision_words(org_id, report_id, version, position, words)`**: the `finding_words` of each finding that has a decision, kept from its first one on, so reading decisions reads the texts of at most the report's current version, however many versions were decided. Every row of `finding_decision_findings` needs one. A later migration that changes `finding_words`, or adds a column to `threatlint_findings`, has to work them out again.
- **`finding_decision_basis(decision_id, position, claim)`**: the claims it rests on.
- **`finding_decision_evidence`**: the evidence it added: `path`, `line`, `reference`, `quote`, `kind`, `verified`, `verification_method`, and the earlier claim it refutes (`refutes_decision_id`, `refutes_position`).
- **`finding_decision_citations`**: which evidence, of this decision or an earlier one, each claim rests on.
- **`settings`** gains four limits: `decisions_per_org_per_day` (5,000), `decision_bytes_per_org` (500 MiB), `decision_bytes_per_person` (100 MiB, in all organizations together) and `decision_bytes_per_report` (48 MiB, of which one person may use a third). They hold exactly: a person records one decision at a time, and an organization counts one at a time. A person's decisions wait for each other before they hold the organization, so a change of the members waits for one of them at most. `changes_per_group` (§11) bounds the `decisions` number too. One person may record a third of the decisions of a day and of all.

A decision writes no event: its own row, which never changes, says who and when.

### Functions

Desktop wrappers are named below; the web gateway has the same as `threatlint_gw_*` with `p_actor` first.

- **`threatlint_decisions(p_org, p_after = null)`** → `{ change, reports: [{ id, version, findings: [{ position, findingId, fingerprint, decision, disposition, by, at }] }], next }`: the current decision of every decided finding of the live reports. Pages hold whole reports, up to about 5,000 findings or 5 seconds of work, so a page may be short or empty; `next` is the `p_after` of the next page, null on the last. `change` is the `decisions` number: a client starts again when it differs between pages.
- **`threatlint_report_decisions(p_org, p_report)`** → `{ change, report, version, findings: [{ positions: [position], findingId, title, fingerprint, alike, decisions: [id] }], decisions: [entry] }`, oldest first, or null without that report. Findings that are the same are one row, with all their positions. `alike` counts the findings of the version with this id and fingerprint. An **entry** is `{ id, disposition, reason, safeBehavior, by, at, evidence, basis }`; `by` is `{ githubId, login }`.
- **`threatlint_record_decision(p_org, p_findings, p_decision)`** → entry, for administrators and analysts. `p_findings` is 1 to 100 of `{ report, version, position, from }`: all are decided, or none. `from` is the id of the newest decision the person saw, null for none. `p_decision` is `{ disposition, reason, safeBehavior, evidence, basis }`, at most 512 KiB, with up to 100 pieces of evidence and 1 to 30 claims.

`record_decision` applies the rules of the Workbench's evidence ledger against the organization's newest decision of each finding, whatever the client checked:

- a FALSE POSITIVE says what safe behaviour was verified, and rests on verified evidence;
- a closed finding (FALSE POSITIVE or REMEDIATED) changes only with new verified evidence that refutes a claim it was closed on;
- REMEDIATED needs new verified evidence of the fix.

Whether evidence was verified is what the person attests: the database cannot check it.

Besides the usual refusals: a viewer is `forbidden`; `suspended`; `limit` past a limit; `not_found` for a report or finding that is not there; `invalid` for anything not as above; and two conflicts, after which nothing was recorded: `conflict: @login decided this after you opened it` and `conflict: this report was published again after you opened it`.

### Behaviour of the migration

It refuses to run without 0005 and records `'0006'`. It can be applied again, and so can 0005 after it, until 0008: 0005 changes and asserts nothing of 0006. Its closing block asserts for what it creates what that of 0005 does. A project without it answers no decisions, and the apps then say that the library has to be updated.

The suite is `web/tests/shared-library-org-decisions-rls.test.cjs`.

## 13. Found counts (migration 0007)

`0007_threatlint_found_counts.sql` counts in how many live reports of an organization a finding is. It only counts: no finding is hidden, joined with another or decided by it.

**Which finding is the same one** is decided by `known_finding`, alike in `web/lib/data/library-model.cjs` (`knownFindingsOf`): the report's workspace, the finding's rule (its title without a rule) and its file without the line, so a finding whose line moved is known again. An address (`https://…`) is kept whole. A second match of a rule in one file is a finding of its own. Its `finding_key` is the SHA-256 of these.

- **`finding_keys(org_id, report_id, version, position, finding_key)`**: the key of each finding of each published version (→ `threatlint_findings`), written by a trigger when the findings are. No row changes (`append_only`).
- **`found_findings(org_id, finding_key, found_count)`**, pk `(org_id, finding_key)`: a count kept in a column, unlike the counts §1 describes, because the owner asked for one. Only a deferred trigger on `threatlint_reports` changes it, in the transaction that publishes or deletes the report: one more for a finding that the report did not have, one less for one it no longer has or when it is deleted. Publishing a version again changes nothing. The organization's change number, which every publish and delete takes, puts them one after the other. A row stays at 0.

`threatlint_list_findings` answers `found_count`, and `threatlint_metric_facts` answers `finding_key`; both also as `threatlint_gw_*`. There is no new function to call. A client without a count, in a project without 0007, says **Not counted**.

It refuses to run without 0006 and records `'0007'`. It can be applied again, and so can 0006 after it, and 0005 until 0008: it then counts everything again. Reports from before it are counted when it is applied. The suite is `web/tests/shared-library-org-found-counts-rls.test.cjs`, with the scenario about found counts in `web/tests/helpers/organizations-conformance.cjs`.

## 14. The organization's model (migration 0008)

`0008_threatlint_organization_model.sql` lets an administrator choose the model an organization reviews with. The choice names a **connection** to a model service; the model is a field of that connection, so it is stored once.

**Fields.** Every model service (`claude`, `bedrock`, `foundry`, `openai`, `gemini`, `grok`) has the fields `model` and `effort`, and `foundry` also `family` (`claude` or `other`; the Workbench checks what a field means, the database its name and size). They are not address fields, and no secret is bound to them: changing one ends no secret and sets no `moved`.

- **`organization_models(id, org_id, integration_id, set_by, set_at)`**, append-only: the newest row of an organization is its choice, and one without `integration_id` says that none is chosen. Row level security, no grants and the no-delete triggers, as in §11.
- **`events`** gains the kinds `organization_model_set` and `organization_model_cleared`. `integration_id` is the connection that was chosen, or was the choice until then. `integration_history` does not list them.

**When a choice ends.** The chosen connection must be live, turned on, and have a model and a saved `apiKey`. A save or a removal after which it has not adds a row without a connection, in the same transaction and by the same person. No other connection takes its place, and it does not come back by itself when the connection can be used again. Deleting the organization adds no row: nobody can read it afterwards.

### Functions

Also as `threatlint_gw_*` with `p_actor` first.

- **`threatlint_organization_model(p_org)`** → `{ change, model }`, for every accepted member. `change` is the `settings` number. `model` is `{ id, integration, setBy, setAt }`, or null when none is chosen. What it runs is in the `fields` of that connection (`threatlint_integrations`).
- **`threatlint_set_organization_model(p_org, p_integration, p_from = null)`** → the same, after the change. `p_integration` null chooses none. `p_from` is the `id` of the choice it started from, null when there was none; when another one counts now it is `conflict: @login changed the organization model after you opened it`. The same choice again changes nothing. A change moves the `settings` number.

Besides the usual refusals: a choice by anyone but an administrator is `forbidden`; `suspended`; `limit` past `config_changes_per_org_per_day` (a choice that is made counts, one that ends does not) or `changes_per_group`; `not_found` for a connection of another organization, a removed one or none; `invalid` when the connection is not a model service, is turned off, or has no model or no API key, and the text says which.

### Behaviour of the migration

It refuses to run without 0007 and records `'0008'`. It replaces four functions of 0005: `integration_provider`, `require_configurator`, `op_save_integration` and `op_remove_integration`. So 0005 refuses to run after it, and a later correction of 0005 belongs in a new migration. It can be applied again, and so can 0006 and 0007 after it. Its closing block asserts for what it creates what that of 0005 does. Nothing is chosen by applying it, and the connections stay as they are.

A project without it answers `PGRST202` for its two functions and refuses the new fields as `invalid`. An app from before it does not know the fields: a connection that such an app saves loses its model, and with it the choice.

The suite is `web/tests/shared-library-org-model-rls.test.cjs`, with the scenarios about the organization's model in `web/tests/helpers/organizations-conformance.cjs`.
