# Supabase project for the team report library

Signed in, Threatlint Desktop (and the Workbench run with `npm start`) publishes each member's reports to one shared library in a Supabase project. Every member sees everyone's findings and reports and can download them as Markdown, PDF or Word. Only a report's owner can change or delete it. The member guide is [docs/shared-library.md](../../docs/shared-library.md). This page is for the **library owner**: the person who creates and runs the Supabase project.

How it works:

- Members sign in with an email one-time code (Supabase Auth). Only the Workbench's local server talks to Supabase. The page never sees a token.
- Members reach the library's tables only through its functions (RPCs), and every function checks the caller itself: a member, and for a change the owner of the report. Members cannot add members, rename themselves, or read or write any table directly.
- Names, email addresses and report text are encrypted in the database with a key in Supabase Vault. Report files are not encrypted.
- Nothing is deleted. A deleted report, an older version and a removed member are kept, hidden. Old files move to the bucket's `archive/` folder, which no member can read.
- Report files live in a private Storage bucket, `threatlint-reports`. Members read another member's files only for the current version of a live report.
- Threatlint hosts no server. There is no Threatlint backend between the Workbench and your project.

The migrations are [migrations/0001_threatlint_shared_library.sql](migrations/0001_threatlint_shared_library.sql) and [migrations/0002_threatlint_history_encryption_directory.sql](migrations/0002_threatlint_history_encryption_directory.sql). Together they create:

| Object | Purpose |
|---|---|
| `public.threatlint_members` | Who may use the library, one row per membership. Only you add and remove members, with the functions in step 3. A removed membership is kept with the time it ended. |
| `public.threatlint_member_name_history` | The names a member had before a rename (history). |
| `public.threatlint_reports` | The shared reports. A deleted report keeps its row, so no Workbench publishes it again. |
| `public.threatlint_report_versions`, `public.threatlint_report_publications`, `public.threatlint_findings`, `public.threatlint_quality_issues` | Every version of each report, each time it was published, and its findings and quality notes (history). Members see only the current version of live reports. |
| `public.threatlint_identities`, `public.threatlint_identity_history`, `public.threatlint_organizations`, `public.threatlint_organization_history`, `public.threatlint_organization_members`, `public.threatlint_invitations`, `public.threatlint_invitation_events` | The directory: a web gateway's organizations, their members and invitations, written only by a web gateway that holds the secret key ([docs/web-app.md](../../docs/web-app.md#record-organizations-and-members-in-supabase)). Empty without one. |
| `public.threatlint_*` functions | The RPCs the Workbench and the web gateway call through the Data API. |
| schema `threatlint_private` | Helper functions, your member functions (step 3), and copies of what the first migration kept. Never add it to Exposed schemas. |
| Vault secrets `threatlint_data_key` and `threatlint_index_key` | The keys that encrypt names, email addresses and report text. Never delete them (step 7, Keys). |
| bucket `threatlint-reports` | Private. 32 MiB a file. Markdown, PDF and Word only. Its `archive/` folder keeps the files no live version uses. |

## 0. Before you start

Use a project for this library only, or one whose other users you trust with the project's Auth settings: the settings below apply to the whole project. Dashboard labels change from time to time; the paths below are the current ones.

| Setting | Where | Value |
|---|---|---|
| Data API | Project Settings → Data API | Enabled, with `public` in **Exposed schemas** |
| Sign-ups | Authentication → Sign In / Providers | **Allow new users to sign up** off |
| Anonymous sign-ins | Authentication → Sign In / Providers | **Allow anonymous sign-ins** off |
| Providers | Authentication → Sign In / Providers | Only **Email** enabled; every unused provider off |
| CAPTCHA | Authentication → Attack Protection | **Enable CAPTCHA protection** off (Threatlint cannot solve one) |
| Email sender | Authentication → Emails → SMTP Settings | Custom SMTP for a team |

The built-in email sender mails only the members of your Supabase organization's team, about 2 messages an hour. For any other address, set up custom SMTP and raise **Authentication → Rate Limits → emails sent per hour** to fit the team.

Check in the SQL editor that the project has no anonymous users and no password users:

```sql
select count(*) filter (where is_anonymous) as anonymous_users,
       count(*) filter (where coalesce(encrypted_password, '') <> '') as password_users
from auth.users;
```

Both counts should be 0. `add_member` in step 3 refuses such accounts anyway.

## 1. Apply the migrations

Apply every file in `migrations/` in order, as the project's `postgres` role, in one of these ways:

- **SQL editor:** open a new query, paste the whole file and run it. Then do the same with the next file.
- **Supabase MCP:** call `apply_migration` for each file in order, with the names `threatlint_shared_library`, then `threatlint_history_encryption_directory`, and the file's content. The MCP server must not be in read-only mode. It asks you to confirm "destructive operations" first. For the first file, those are its `drop policy if exists` statements for its own policies, and the deletes and updates inside its functions, none of which touches anything else. For the second, they are its `drop policy if exists` statements, its `drop column` of the columns it replaces with encrypted ones, its table rewrites and its updates; it deletes no data. A client that runs without a window, such as `claude -p`, cancels that confirmation, so apply them from an interactive session. The client may also pass the `\uXXXX` escapes in the display name checks as the characters themselves. Both forms reject the same characters, but the recorded migration text then differs from the file by those bytes.
- **psql:** `psql --single-transaction -v ON_ERROR_STOP=1 -f <file>`, with the project's session pooler connection string. Use it for a large library: encrypting takes minutes per 500,000 findings.

Always apply a file as one transaction. The SQL editor and the MCP do; with psql, use the two options above.

Before you apply `0002_threatlint_history_encryption_directory.sql`:

- **Update every member's Threatlint** to a release that ships that file. An older Workbench cannot use the library afterwards: a new sign-in never finishes (Settings keeps saying it is checking the membership), an existing sign-in keeps publishing but cannot download reports, and its folder fills up because it never archives old files.
- **Check Vault and pgcrypto.** The migration needs both. They are on by default (Database → Extensions).
- **Mind your backups.** The migration drops the plaintext columns only after it has written their encrypted copies, and it rewrites the tables, so the old values leave the live files. Earlier backups and point-in-time recovery still hold the plaintext for their retention period.

The migrations stop with a clear error if the project has no `auth` or `storage` schema, no `service_role`, no Vault or a pgcrypto outside the `extensions` schema, or if they run as a role that cannot bypass row level security. Their helper functions read `storage.objects` and Vault, so they need `postgres`. The second migration creates the two Vault keys if they are missing and nothing is encrypted yet. It never creates a key over encrypted data: if a key is missing or changed, it stops and says so (step 7, Keys).

Afterwards, apply only the latest file again, at any time. It creates only what is missing, replaces its functions, drops and recreates its policies and triggers, and applies its grants again. It also makes the bucket private again with its limits, even if someone changed them in the Dashboard. Applied again on a project with the second migration, the first one changes nothing: its run becomes read-only.

Then check the result:

```sql
select public, file_size_limit, allowed_mime_types
from storage.buckets where id = 'threatlint-reports';
-- false | 33554432 | {text/markdown,application/pdf,application/vnd.openxmlformats-officedocument.wordprocessingml.document}

select grantee, table_name, privilege_type
from information_schema.role_table_grants
where table_schema = 'public' and table_name like 'threatlint\_%'
  and grantee in ('anon', 'authenticated', 'service_role')
order by table_name;
-- no rows: the API roles reach the library only through its functions

select name from vault.decrypted_secrets
where name in ('threatlint_data_key', 'threatlint_index_key') order by name;
-- threatlint_data_key
-- threatlint_index_key

select rolname, has_schema_privilege(rolname, 'vault', 'USAGE') as vault
from pg_roles where rolname in ('anon', 'authenticated') order by rolname;
-- anon | false
-- authenticated | false
```

## 2. Set up the sign-in email

Threatlint signs members in with the **code** from the email, never with a link. Corporate mail scanners such as Safe Links, Mimecast and Proofpoint open links in incoming mail. Opening the link uses up the same one-time token, and the member's code then fails.

1. **Authentication → Emails → Templates → Magic Link:** replace the whole body with a message that holds only the code. For example:

   ```html
   <h2>Your Threatlint sign-in code</h2>
   <p>Enter this code in Threatlint: <strong>{{ .Token }}</strong></p>
   <p>It expires in a few minutes. If you did not ask for it, ignore this email.</p>
   ```

   Remove every `{{ .ConfirmationURL }}` and `{{ .TokenHash }}`. Leave the Confirm signup and Invite templates alone: sign-ups are off, and you create members already confirmed.

2. **Authentication → Sign In / Providers → Email:** set **Email OTP Expiration** to between 300 and 600 seconds. Optionally, set **Email OTP Length** to 8. Threatlint accepts codes of 6 to 10 digits.

## 3. Add a member

1. Go to **Authentication → Users → Add user → Create new user**. Enter the member's email, check **Auto Confirm User**, and leave the password empty.

   Do not use **Invite**. An invited user stays unconfirmed until they open the invitation link. Until then, requesting a code fails with "Your account is not confirmed yet".

   If the member signs in to a Threatlint web gateway with GitHub, and that gateway holds this project's secret key, the gateway has already created this user for their verified email. Skip to the next step. See [Create Supabase users on sign-in](../../docs/web-app.md#create-supabase-users-on-sign-in).

2. In the SQL editor, add the member with the name every member will see:

   ```sql
   select threatlint_private.add_member('alice@example.com', 'Alice');
   ```

3. Check that it answers `added`. Otherwise it says what is wrong: no confirmed, active user without a password has that email; the name looks like another member's; or the name breaks the rules below. Fix the account or the name and run it again. `already a member` means the user is a member now.

A display name has 1 to 80 characters, with no leading or trailing spaces and no control, bidirectional or invisible characters. It must also differ from every other member's name, ignoring case and full-width look-alikes. Members see each other's names.

Rename a member, or list the members. A rename keeps the old name, and the list shows every membership, including ended ones with the time they ended (`removed_at`):

```sql
select threatlint_private.rename_member('alice@example.com', 'Alice Analyst');
select * from threatlint_private.list_members() order by added_at;
```

## 4. Give members the project

Members need two values:

| Value | Where | Example |
|---|---|---|
| Project URL | Project Settings → Data API | `https://abcdefghijklmnopqrst.supabase.co` |
| Publishable key | Project Settings → API Keys | `sb_publishable_example` |

Neither value is a secret. The URL names the project, and the publishable key lets a client ask it for a sign-in code. Row level security and the functions protect the data. Never hand out a secret key (`sb_secret_…`) or the legacy `service_role` key. Threatlint refuses both, and either would bypass every rule above.

Distribute the values by any of these (the environment variables take precedence over `org.json`):

- the environment variables `THREATLINT_SUPABASE_URL` and `THREATLINT_SUPABASE_PUBLISHABLE_KEY`;
- `~/.threatlint/org.json`: `{"supabaseUrl": "https://abcdefghijklmnopqrst.supabase.co", "supabasePublishableKey": "sb_publishable_example"}`;
- the `org.json` bundled with a company installer;
- the organization parameter in AWS Parameter Store that setup imports with `--org-parameter` (the keys `supabaseUrl` and `supabasePublishableKey`).

A threatlint:// setup link cannot set or change these values. A project URL on a custom domain must be listed in `THREATLINT_SUPABASE_ALLOWED_HOSTS` (comma separated). Then members sign in from **Settings → General → Team library** ([docs/shared-library.md](../../docs/shared-library.md)).

## 5. Remove a member

End the membership. It takes effect on the member's very next request:

```sql
select threatlint_private.remove_member('alice@example.com');
```

It answers `removed`, or `not a member`. The membership is kept with the time it ended, and a later `add_member` starts a new one. If the email no longer matches, for example because the user's email was changed, use the `user_id` from `list_members()` (step 3): `select threatlint_private.remove_member_by_id('<user id>');`.

After that, the member reads nothing, publishes nothing, and downloads nothing through Threatlint or the API. Their Workbench may keep a refresh token, and Supabase refresh tokens never expire, but every function and file checks the membership on each request.

Threatlint itself never creates signed URLs; every download goes through the authenticated Storage endpoint, which applies the bucket's policies. A member can still create signed URLs by calling the Storage API directly with their own sign-in, for any file they can read. Such a URL works without a sign-in until it expires, even after you remove them. It reaches only files they could already download. Files move to the archive when their report is deleted or replaced, and a signed URL to the old name should then stop working; that is not verified. If that matters, have the reports deleted or republished.

Never delete the user. **Delete user** fails while they own reports or memberships, because the library refuses deletes. Instead:

1. Remove the membership first (above).
2. To end their sessions, ban the user (**Authentication → Users → … → Ban user**).

Both only update rows. Do not use the Admin API's soft delete (`should_soft_delete`) either: it keeps the `auth.users` row, but it also removes the user's sessions and identity rows for good.

Their reports stay in the library until they delete them, which they can do only while they are a member.

## 6. Optional: refuse accounts outside your domain

Sign-ups are off, so only you create users. As defense in depth, a **Before User Created** auth hook can refuse any email outside your domain, even an account created by mistake. Replace `example\.com` with your domain:

```sql
create or replace function public.threatlint_before_user_created(event jsonb)
returns jsonb
language plpgsql
as $$
begin
  if coalesce(event -> 'user' ->> 'email', '') !~* '@example\.com$' then
    return jsonb_build_object('error', jsonb_build_object(
      'http_code', 403, 'message', 'This project accepts accounts of example.com only'));
  end if;
  return '{}'::jsonb;
end
$$;
grant execute on function public.threatlint_before_user_created(jsonb) to supabase_auth_admin;
revoke execute on function public.threatlint_before_user_created(jsonb) from public, anon, authenticated;
```

Then select it in **Authentication → Hooks → Before User Created** (Postgres function). Supabase's Auth Hooks documentation describes the current event format.

## 7. Keys, backups and limits

- **Publishable key:** to rotate it, create a new one in Project Settings → API Keys, distribute it, then delete the old one. Members stay signed in.
- **Project URL:** a change of project signs every Workbench out. A member's answer about sharing existing reports is asked again for the new project.
- **Keys:** the library keeps two keys in Vault, `threatlint_data_key` and `threatlint_index_key`. The second migration creates them; nobody types them. Rotate them with the query below, which keeps the old keys under `_retired_` names (backups taken before a rotation still need them):

  ```sql
  select threatlint_private.rotate_keys();
  ```

  Members keep reading while it runs. Publishes and the gateway's directory records wait for it (a publish at most 3 s, then the Workbench tries again later), so nothing is encrypted with the old key.

  Never delete a `threatlint_*` secret. If one is lost or changed, the library answers "unavailable" and the project's logs say `library_key_missing` or `library_key_wrong`. Restore the key from where you kept it. Applying the migration again does not create a new one over encrypted data.

  Moving to another project: before you restore a backup there, read both keys in the old project's SQL editor and keep them offline. In the new project, add them on the Dashboard's Vault page under the same names (not as SQL, which would keep them in the editor's history), **before** you apply the second migration there.

  ```sql
  select name, decrypted_secret from vault.decrypted_secrets
  where name in ('threatlint_data_key', 'threatlint_index_key');
  ```

- **What encryption covers:** it protects against reading the tables without the key: the Table editor, a mistaken grant, logs and `pg_dump` files. A logical dump holds Vault's secrets only encrypted with Supabase's root key, which Supabase keeps outside the database. It does not protect against the `postgres` role or anyone with the SQL editor, against members (the functions give them the plain text), or against a point-in-time restore inside the same project. Report files (Markdown, PDF and Word) in Storage are not encrypted, live or archived, and they hold the same finding text. Titles, labels, finding titles, rules, CWEs and scanners stay unencrypted, also those of deleted and older versions.
- **Refresh tokens:** they never expire. Removing the membership (step 5) is the kill switch. Banning the user ends the session itself.
- **Backups:** deleting a report hides it from every member at once. The library keeps the report, every earlier version, and their findings and texts, encrypted in the database, and moves its files to the bucket's `archive/` folder, where no member can read them. The files are not encrypted. Titles, labels and finding titles stay readable to you in the database. Supabase's backups hold the same data for their retention period, and backups from before migration 0002 hold it unencrypted. Tell members so; the Workbench's Settings (**Settings → General → Team library**) and banner say that the project and its backups may keep deleted reports.
- **Deleted reports:** a deleted report is never removed. A member may have at most 20,000 report ids, live and deleted, that are not purged, so a member who keeps publishing and deleting reports is eventually refused new ones, with a message that names their deleted reports. A purge marks deleted reports older than 180 days so they no longer count (or mark one: add `and id = '<id>'`):

  ```sql
  update public.threatlint_reports
  set purged_at = (extract(epoch from now()) * 1000)::bigint
  where deleted_at < (extract(epoch from now() - interval '180 days') * 1000) and purged_at is null;
  ```

  A purged report is still never published again.
- **History:** every version of a report is kept, so the database and the archive grow with every republish. A member may publish at most 8 GiB of versions in any 30 days (the history quota below). See how much is kept:

  ```sql
  select (select count(*) from public.threatlint_report_versions) as versions,
         (select count(*) from public.threatlint_report_publications) as publications,
         pg_size_pretty(pg_total_relation_size('public.threatlint_findings')) as findings_size;
  ```

- **Time limits:** each function sets `statement_timeout = '25s'`. PostgREST 12 and later, as Supabase runs it, apply that to the request; called any other way, the caller's own timeout applies (Supabase's default for `authenticated` is 8 s). A member's publishes run one at a time: a publish that waits more than 3 s for the member's other publish (or for a report id another member is writing) stops with SQLSTATE 55P03, and one that runs past the time limit stops with 57014. Either is tried again on a later sync, never refused. To give every Data API request more time, set it on the role; this applies to the whole project:

  ```sql
  alter role authenticated set statement_timeout = '25s';
  notify pgrst, 'reload config';
  ```

- **Quotas**, the same as the web gateway's (`library-model.cjs` QUOTAS), plus the library's own history quota:

  | Scope | Reports | Bytes (files plus report and finding text) | Findings |
  |---|---|---|---|
  | One member | 2,000 | 2 GiB | 100,000 |
  | The whole library | 20,000 | 20 GiB | 500,000 |
  | History: one member, versions published in any 30 days | – | 8 GiB | – |

  A report has at most 5,000 findings and 32 MiB a file. The first two rows count the current versions of live reports. A new version of a report already in the library is refused only if it grows past a quota. A member's own quotas are exact. The library's are approximate: two members publishing at the same moment are each checked without the other's report, so the library can pass a quota by about one report per member publishing at once. Your Supabase plan's database and storage limits apply as well. Find the largest owners with:

  ```sql
  select coalesce(m.display_name, r.owner_id::text) as owner, count(*) as reports,
         pg_size_pretty(sum(p.bytes)) as size
  from public.threatlint_reports r
  join public.threatlint_report_publications p on p.id = r.current_publication_id
  left join threatlint_private.list_members() m on m.user_id = r.owner_id and m.removed_at is null
  where r.deleted_at is null group by 1 order by sum(p.bytes) desc;
  ```

- **Storage:** the bucket checks its own caps, separately from the quotas above: each member's folder holds fewer than 6,100 files and less than 2 GiB + 128 MiB, counting refused uploads until a member's Workbench moves them to the archive, an hour or more after their upload (the published files of a deleted report and of a replaced version at once). Published files in the archive are not counted, and the archive is never emptied. Files no publish counted in the archive (refused uploads, uploads under a deleted report, files of an older version uploaded again and not published again) count against a cap of their own, the same as the folder's. See the archive's size under **Storage → threatlint-reports → archive**. These caps are approximate under concurrent uploads: uploads of one member that run at the same moment are checked together and can pass a cap by their number times 32 MiB, after which further uploads are refused. Uploads still in progress (resumable or S3 multipart uploads) are not counted at all. A file with custom metadata (Storage's `x-metadata`) is refused, because nothing would count it. If you do not use Storage's S3 protocol, turn it off in the project's Storage settings (S3 connection).

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| "… has no account in this library" | No user with that email: step 3. |
| "Your account is not confirmed yet" | The user was invited, or created without Auto Confirm: confirm the user (the Admin API `PUT /auth/v1/admin/users/<id>` with `{"email_confirm": true}`), step 3. |
| "The code is wrong or has expired, or a mail link scanner used it" | The template still has a link (step 2), or the code expired: request a new one. |
| "Too many requests" | Supabase's Auth rate limits: wait, or raise the email limit with custom SMTP (step 0). |
| "… you are not a member of this library yet" | The user exists but is not a member: `add_member`, step 3, item 2. |
| A report stays unpublished with a quota message | The member or library is at a quota (step 7): delete reports that are no longer needed. At the history quota, publish later. |
| "… counting the … you deleted" | The member has 20,000 report ids with their deleted reports: purge old deleted reports (step 7, Deleted reports). |
| "The team library is unavailable", and the project's logs say `library_key_missing` or `library_key_wrong` | A Vault key is missing or changed: restore it (step 7, Keys). |
| Applying the first migration answers "cannot execute … in a read-only transaction" | The project already has the second migration: apply only the latest file (step 1). |
| A member's Workbench never finishes signing in | Their Threatlint is older than the release that ships the second migration: update it (step 1). |
