# Supabase project for the team report library

Signed in, Threatlint Desktop (and the Workbench run with `npm start`) publishes each member's reports to one shared library in a Supabase project. Every member sees everyone's findings and reports and can download them as Markdown, PDF or Word. Only a report's owner can change or delete it. The member guide is [docs/shared-library.md](../../docs/shared-library.md). This page is for the **library owner**: the person who creates and runs the Supabase project.

How it works:

- Members sign in with an email one-time code (Supabase Auth), or with GitHub once you turn that on for the desktop releases ([step 9](#9-github-sign-in-in-the-desktop-releases)). Only the Workbench's local server talks to Supabase. The page never sees a token.
- Members read through row level security. Every write goes through a `security definer` function (an RPC), which checks the caller itself: a member, and the owner of the report. Members cannot add members, rename themselves, or write any table directly.
- Report files live in a private Storage bucket, `threatlint-reports`. Members read another member's files only for the current version of a live report.
- Threatlint hosts no server. There is no Threatlint backend between the Workbench and your project.

There are three migrations. Apply them in order:

- [migrations/0001_threatlint_shared_library.sql](migrations/0001_threatlint_shared_library.sql), the shared report library;
- [migrations/0002_threatlint_gateway_directory.sql](migrations/0002_threatlint_gateway_directory.sql), the organizations and member invitations of a Threatlint web gateway. Only the gateway reaches these, with the project's secret key ([docs/web-app.md](../../docs/web-app.md#invitations-and-organizations-in-supabase)). Apply it even if you run no gateway: it adds nothing members can reach.
- [migrations/0003_threatlint_list_reports_agent_aliases.sql](migrations/0003_threatlint_list_reports_agent_aliases.sql), which only replaces the report list function so its agent filter also lists reports published under an agent's retired id (`appsec-fp-reviewer`, now `appsec-findings-reviewer`). It changes no table, row, policy or grant. Until it is applied, the Workbench still works, but the agent filter does not list reports published before the rename.

The first two create:

| Object | Purpose |
|---|---|
| `public.threatlint_members` | Who may use the library. Only you add and remove rows. |
| `public.threatlint_reports`, `public.threatlint_findings` | The shared reports and their findings. A deleted report keeps a tombstone row, so no Workbench publishes it again. |
| `public.threatlint_*` functions | The RPCs the Workbench calls through the Data API. |
| `public.threatlint_organizations`, `public.threatlint_invitations`, `public.threatlint_invitation_tokens`, `public.threatlint_invitation_claims`, `public.threatlint_invitation_events` | The web gateway's organizations, its email invitations, each link sent (only a SHA-256 hash of its token), the accounts waiting for an administrator's approval, and the history of each invitation. Email addresses and names are encrypted by the gateway before they arrive. Rows are never deleted: an invitation ends with a status. |
| `public.threatlint_gateway_*` functions | The RPCs the web gateway calls with the secret key. Only `service_role` may run them. |
| schema `threatlint_private` | Helper functions. Never add it to Exposed schemas. |
| bucket `threatlint-reports` | Private. 32 MiB a file. Markdown, PDF and Word only. |

A fourth migration, [migrations/0004_threatlint_organizations.sql](migrations/0004_threatlint_organizations.sql), applied after the first three (it does not need 0003), replaces this library with GitHub sign-in and organizations; once it is applied, 0001 and 0003 refuse to run again. Do not apply it to a project members use until a Threatlint release supports it: see [step 8](#8-organizations-migration-0004). A fifth, [migrations/0005_threatlint_organization_data.sql](migrations/0005_threatlint_organization_data.sql), adds the organizations' connections and settings to it: see [Connections and settings](#connections-and-settings-migration-0005). A sixth, [migrations/0006_threatlint_organization_decisions.sql](migrations/0006_threatlint_organization_decisions.sql), adds their triage decisions: see [Triage decisions](#triage-decisions-migration-0006). A seventh, [migrations/0007_threatlint_found_counts.sql](migrations/0007_threatlint_found_counts.sql), counts how often each finding was found: see [Found counts](#found-counts-migration-0007). An eighth, [migrations/0008_threatlint_github_access.sql](migrations/0008_threatlint_github_access.sql), lets the members of a GitHub organization into the Threatlint organization it is connected to: see [Members of a GitHub organization](#members-of-a-github-organization-migration-0008). A ninth, [migrations/0009_threatlint_organization_model.sql](migrations/0009_threatlint_organization_model.sql), lets an administrator choose the organization's model: see [The organization's model](#the-organizations-model-migration-0009).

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

Both counts should be 0. The member query in step 3 refuses such accounts anyway.

## 1. Apply the migration

Apply `0001_threatlint_shared_library.sql`, then `0002_threatlint_gateway_directory.sql`, then `0003_threatlint_list_reports_agent_aliases.sql`, as the project's `postgres` role, either way:

- **SQL editor:** open a new query, paste the whole file and run it. Then do the same with the next file.
- **Supabase MCP:** call `apply_migration` with the name `threatlint_shared_library` and the first file's content, then with `threatlint_gateway_directory` and the second's, then with `threatlint_list_reports_agent_aliases` and the third's. The MCP server must not be in read-only mode. It asks you to confirm "destructive operations" first. For the first file those are its `drop policy if exists` statements for its own policies, and the deletes and updates inside its functions; for the second, its `drop trigger if exists` statements for its own no-delete and append-only triggers, and the updates inside its functions (it has no deletes). None of them touches anything else. A client that runs without a window, such as `claude -p`, cancels that confirmation, so apply it from an interactive session. The client may also pass the `\uXXXX` escapes in the `display_name` check as the characters themselves. Both forms reject the same characters, but the recorded migration text then differs from the file by those bytes.

The migration stops with a clear error if the project has no `auth` or `storage` schema, or if it runs as a role that cannot bypass row level security. Its helper functions read `storage.objects`, so they need `postgres`. The second migration stops if the first is missing, or if the project has no `service_role` role.

You can apply each again at any time, until migration 0004 is applied ([step 8](#8-organizations-migration-0004)): from then on the first and third refuse to run. The third only replaces its function, which keeps its grants.

The repository's tests apply all three migrations, in order and twice, to a real PostgreSQL database with Supabase's API roles, `auth` and `storage` stubbed as a project has them ([web/tests/helpers/supabase-pg.cjs](../../web/tests/helpers/supabase-pg.cjs)), and check the row level security, the functions (the agent filter of the third included) and the Workbench against them. A separate suite ([web/tests/shared-library-orgs-rls.test.cjs](../../web/tests/shared-library-orgs-rls.test.cjs)) applies 0004 after them, twice, checks its organization rules and checks that the first and third then refuse. CI runs them on every pull request and on pushes to `main` and `feature/**` branches (the **PostgreSQL tests** job of [tests.yml](../../.github/workflows/tests.yml)). To run them yourself, set `THREATLINT_TEST_DATABASE_URL` to a superuser URL of a throwaway PostgreSQL on this machine (for example `postgres://postgres@127.0.0.1:5432/postgres`) and run `npm --prefix web test`; without it these tests are skipped.

The first two can be applied again too: they create only what is missing, replace their functions, drop and recreate their policies and triggers, and apply their grants again. The first also makes the bucket private again with its limits, even if someone changed them in the Dashboard.

The gateway tables of the second migration have row level security on and no policy, and every right on them is revoked from `anon`, `authenticated` and `service_role`. Not even the secret key reads or writes them through the Data API: the gateway goes through the `threatlint_gateway_*` functions, which only `service_role` may run. A trigger refuses every `delete` and `truncate` on them, also yours in the SQL editor, and any change to the invitation history.

Then check the result:

```sql
select public, file_size_limit, allowed_mime_types
from storage.buckets where id = 'threatlint-reports';
-- false | 33554432 | {text/markdown,application/pdf,application/vnd.openxmlformats-officedocument.wordprocessingml.document}

select grantee, table_name, privilege_type
from information_schema.role_table_grants
where table_schema = 'public' and table_name like 'threatlint\_%'
  and grantee in ('anon', 'authenticated')
order by table_name;
-- exactly three rows: authenticated, SELECT, one for each of the three library tables (the gateway tables have none)
```

```sql
select p.proname,
       has_function_privilege('anon', p.oid, 'execute') as anon,
       has_function_privilege('authenticated', p.oid, 'execute') as authenticated,
       has_function_privilege('service_role', p.oid, 'execute') as service_role
from pg_proc p
where p.pronamespace = 'public'::regnamespace and p.proname like 'threatlint\_gateway\_%'
order by p.proname;
-- one row for each threatlint_gateway function: false | false | true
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

2. In the SQL editor, give the member the name every member will see:

   ```sql
   insert into public.threatlint_members (user_id, display_name, email)
   select id, 'Alice', email from auth.users
   where email = 'alice@example.com' and email_confirmed_at is not null
     and not coalesce(is_anonymous, false) and coalesce(encrypted_password, '') = '';
   ```

3. Check that exactly **one** row was inserted. Zero rows means the account is missing, not confirmed, anonymous, or has a password. Fix the account and run the query again.

A display name has 1 to 80 characters, with no leading or trailing spaces and no control, bidirectional or invisible characters. It must also differ from every other member's name, ignoring case and full-width look-alikes. Members see each other's names and email addresses.

Rename a member, or list the members:

```sql
update public.threatlint_members set display_name = 'Alice Analyst' where email = 'alice@example.com';
select display_name, email, added_at from public.threatlint_members order by added_at;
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

An optional third value, `supabaseSignIn`, says how members sign in: `email` (the default, the email code of this library) or `github`. It is set the same ways: `THREATLINT_SUPABASE_SIGN_IN`, `"supabaseSignIn"` in `org.json`, or the organization parameter's `supabaseSignIn` key. Leave it out until GitHub sign-in is turned on ([section 9](#9-github-sign-in-in-the-desktop-releases)); members who run `npm start`, or who set this project's URL in a desktop release that carries another project, then set it to `github` themselves ([Email code or GitHub](../../docs/shared-library.md#email-code-or-github)).

A threatlint:// setup link cannot set or change these values. A project URL on a custom domain must be listed in `THREATLINT_SUPABASE_ALLOWED_HOSTS` (comma separated). Then members sign in on the desktop app's login page or, with `npm start`, from **Settings → General → Team library** ([docs/shared-library.md](../../docs/shared-library.md)).

## 5. Remove a member

Delete the membership. It takes effect on the member's very next request:

```sql
delete from public.threatlint_members where email = 'alice@example.com';
```

After that, the member reads nothing, publishes nothing, and downloads nothing through Threatlint or the API. Their Workbench may keep a refresh token, and Supabase refresh tokens never expire, but every table, function and file checks the membership on each request.

Threatlint itself never creates signed URLs; every download goes through the authenticated Storage endpoint, which applies the bucket's policies. A member can still create signed URLs by calling the Storage API directly with their own sign-in, for any file they can read. Such a URL works without a sign-in until it expires or the file is deleted, even after you remove them. It reaches only files they could already download. If that matters, delete those files, or have the reports republished so their old files are removed.

Their reports stay in the library under their name until you remove them. To remove the account and its reports as well:

1. Delete the member's files: **Storage → threatlint-reports →** the folder named after their user id → select everything → **Delete**. Or delete them through the Storage API. Never delete rows of `storage.objects` with SQL: that orphans the stored files, and Supabase refuses to delete a user who still owns Storage objects.
2. Delete the user (**Authentication → Users → … → Delete user**). This also deletes their membership, reports and findings.

To keep their reports but end every session instead, ban the user (**Authentication → Users → … → Ban user**).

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

- **The gateway's encryption key** (`THREATLINT_SUPABASE_ENCRYPTION_KEY`, only in the gateway's `web.env`): it encrypts the invited email addresses, the names of inviters and of accounts waiting for approval, and the organization names before they reach this project. The project never holds it. Back it up with the gateway's other secrets: if it is lost, those columns cannot be read again, and the gateway answers that the invitation store is unavailable. To rotate it:
  1. Generate a new key (`openssl rand -base64 32`). Set it as `THREATLINT_SUPABASE_ENCRYPTION_KEY`, and move the old one to `THREATLINT_SUPABASE_PREVIOUS_ENCRYPTION_KEYS` (comma separated).
  2. Restart the gateway. It reads values under either key, finds an invited email under either, and seals every value again with the new key in the background.
  3. Once this query answers only the new key's id, for all five encrypted columns (the invited email and the inviter's name of each invitation, the email and name of each account that claimed one, and each organization's name), remove the old key and restart again. A rotation of many rows can take more than one start:

     ```sql
     select split_part(email_ciphertext, ':', 2) as key_id, count(*) from public.threatlint_invitations group by 1
     union all
     select split_part(invited_by_name_ciphertext, ':', 2), count(*) from public.threatlint_invitations group by 1
     union all
     select split_part(claimant_email_ciphertext, ':', 2), count(*) from public.threatlint_invitation_claims where claimant_email_ciphertext is not null group by 1
     union all
     select split_part(claimant_name_ciphertext, ':', 2), count(*) from public.threatlint_invitation_claims group by 1
     union all
     select split_part(name_ciphertext, ':', 2), count(*) from public.threatlint_organizations group by 1;
     ```
- **Invitations are never deleted.** An invitation that ends keeps its row with the status `accepted`, `revoked`, `declined`, `expired` or `withdrawn` (an email that could not be sent, with `deleted_at` set), and every link and claim with its own status. The trigger refuses a `delete` or `truncate` on these tables.

- **Publishable key:** to rotate it, create a new one in Project Settings → API Keys, distribute it, then delete the old one. Members stay signed in.
- **Project URL:** a change of project signs every Workbench out. A member's answer about sharing existing reports is asked again for the new project.
- **Refresh tokens:** they never expire. Deleting the membership (step 5) is the kill switch. Banning or deleting the user ends the session itself.
- **Backups:** deleting a report removes its findings, texts and files at once. The tombstone row keeps the id, owner, title, source kind, installation id, version, formats and times, so a republish of the same id is answered "deleted"; its label, source label, workspace and agent are cleared. Supabase's database backups (and point-in-time recovery, if enabled) still hold the deleted text for their retention period. Tell members so; the Workbench's Settings (**Settings → General → Team library**) and banner say it too.
- **Deleted reports:** tombstones stay until you purge them. They count against no quota but one: a member may have at most 20,000 rows, live and deleted, so a member who keeps publishing and deleting reports is eventually refused new ones, with a message that names their deleted reports. Purge tombstones older than 180 days (or remove one: add `and id = '<id>'`):

  ```sql
  delete from public.threatlint_reports
  where deleted_at < (extract(epoch from now() - interval '180 days') * 1000);
  ```

  A Workbench that still holds a purged report on its computer can publish it again, as a new report.
- **Time limits:** each function sets `statement_timeout = '25s'`. PostgREST 12 and later, as Supabase runs it, apply that to the request; called any other way, the caller's own timeout applies (Supabase's default for `authenticated` is 8 s). A member's publishes run one at a time: a publish that waits more than 3 s for the member's other publish (or for a report id another member is writing) stops with SQLSTATE 55P03, and one that runs past the time limit stops with 57014. Either is tried again on a later sync, never refused. To give every Data API request more time, set it on the role; this applies to the whole project:

  ```sql
  alter role authenticated set statement_timeout = '25s';
  notify pgrst, 'reload config';
  ```

- **Quotas**, the same as the web gateway's (`library-model.cjs` QUOTAS):

  | Scope | Reports | Bytes (files plus report and finding text) | Findings |
  |---|---|---|---|
  | One member | 2,000 | 2 GiB | 100,000 |
  | The whole library | 20,000 | 20 GiB | 500,000 |

  A report has at most 5,000 findings and 32 MiB a file. A new version of a report already in the library is refused only if it grows past a quota. A member's own quotas are exact. The library's are approximate: two members publishing at the same moment are each checked without the other's report, so the library can pass a quota by about one report per member publishing at once. Your Supabase plan's database and storage limits apply as well. Find the largest owners with:

  ```sql
  select m.display_name, count(*) as reports, pg_size_pretty(sum(r.bytes)) as size
  from public.threatlint_reports r left join public.threatlint_members m on m.user_id = r.owner_id
  where r.deleted_at is null group by m.display_name order by sum(r.bytes) desc;
  ```

- **Storage:** the bucket checks its own caps, separately from the quotas above: each member's folder holds fewer than 6,100 files and less than 2 GiB + 128 MiB, counting replaced and refused files until a member's Workbench cleans them up, an hour or more after their upload. These caps are approximate under concurrent uploads: uploads of one member that run at the same moment are checked together and can pass a cap by their number times 32 MiB, after which further uploads are refused. Uploads still in progress (resumable or S3 multipart uploads) are not counted at all. A file with custom metadata (Storage's `x-metadata`) is refused, because nothing would count it. If you do not use Storage's S3 protocol, turn it off in the project's Storage settings (S3 connection).

## 8. Organizations (migration 0004)

Migration 0004 changes the library from one list of members to organizations. A person is their GitHub account. Anyone who signs in with GitHub can create an organization. Its administrators add people by GitHub account or invite them by GitHub username, and each person gets a role: administrator, analyst or viewer. Invitations by email address are sent from a Threatlint web gateway, which keeps the addresses encrypted in the tables of migration 0002; when the invited person accepts and signs in with GitHub, the gateway adds their account. Each organization has its own library. The database contract is [organizations-contract.md](organizations-contract.md).

Nothing in these tables is ever deleted. A membership, an invitation or a report ends with a status and a time and keeps its row, and a trigger refuses every `delete` and `truncate` on them, also yours in the SQL editor, even with `session_replication_role` set to `replica`. Once 0004 is applied, the introduction at the top of this page (how it works, and the table of what the migrations create), step 0's **Sign-ups** and **Providers** rows, steps 2, 3, 5 and 7 and the Troubleshooting table (but its rows that name migration 0004) describe the library it replaces, not the organizations. 0004 needs the GitHub provider instead, which is configured with the organizations release. Members sign in with GitHub only, not with an email code (see [Sign-in with GitHub only](#sign-in-with-github-only) below); administrators and analysts may delete any report of their organization, not only their own; deleting a Supabase user keeps their person, memberships and reports (only the links to the user are cleared: the person's Supabase user, and the uploader of each version they published, the one change the triggers let through on a version), the purge of deleted reports in step 7 is refused, and a deleted report keeps the texts, findings and file records of every version it had (see [Deleted reports](#deleted-reports) below).

**Do not apply it yet to a project members use.** It replaces this library's members table, reports, findings and functions. A Threatlint release without organization support can then neither sign in to the library nor publish. Apply it only when a Threatlint release whose notes say the team library uses organizations is out for the desktop app and for any web gateway that uses this project. Sign-in with GitHub is set up as part of that release.

### What happens to this library

Nothing needs emptying. On its first run, the migration moves this library's three tables into the private schema as `threatlint_private.archive_0001_members`, `archive_0001_reports` and `archive_0001_findings`, unchanged, where no member, key or function reaches them. If you turned Realtime on for one of them (you added it to the `supabase_realtime` publication), it takes that table out of the publication first; a publication of every table, or of every table of schema `public`, is refused instead (see [Apply it](#apply-it)). Their files stay in the `threatlint-reports` bucket, where no policy reaches them either. Organizations start empty: nothing of this library is carried into them. Ask members to keep what they need; each Workbench keeps its own reports on its own computer.

### Apply it

Apply it after 0001, 0002 and 0003, as the project's `postgres` role, in one transaction. It does not need 0003: that one only replaces the report list of 0001, which 0004 replaces with its own (its agent filter lists reports published under an agent's retired id too).

- **SQL editor:** paste the whole file and run it. Copy it as UTF-8 text: its slug function (`threatlint_private.new_slug`) holds the range of combining accents U+0300 to U+036F, its two ends written as literal characters, which a copy in another encoding turns into other characters (on macOS, `LANG=en_US.UTF-8 pbcopy < 0004_threatlint_organizations.sql`). A wrong copy still ends in "Success", so afterwards run `select threatlint_private.new_slug('Café Müller');`: on a project with no organization of that name it must answer `cafe-muller`.
- **Supabase MCP:** call `apply_migration` with the name `threatlint_organizations` and the file's content, from an interactive session (see step 1).
- **psql:** `psql --single-transaction -v ON_ERROR_STOP=1 -f 0004_threatlint_organizations.sql`, connected as `postgres`.

None of its tables may be in Realtime's `supabase_realtime` publication. Of the tables you turned Realtime on for one by one, this library's three need nothing: the first application takes them out (see [What happens to this library](#what-happens-to-this-library)). Any other table of these migrations in the publication, such as one of 0002's invitation tables or a table of 0004 added after it was applied, stops the migration at its closing check, changing nothing, with `Verification failed: <table> is in the supabase_realtime publication`: take that table out (`alter publication supabase_realtime drop table <table>`) and apply 0004 again. A publication `FOR ALL TABLES`, or `FOR TABLES IN SCHEMA public`, would publish every table of this library and of 0002, and no table can be taken out of it, so the migration refuses it before changing anything, with a message naming the publication and what to do: for a schema, `alter publication supabase_realtime drop tables in schema public` and then `alter publication supabase_realtime add table <table>` for each table you stream; for all tables, `drop publication supabase_realtime; create publication supabase_realtime;` and then the same `add table` for each. Apply 0004 again afterwards.

It ends by checking its own grants, function settings, no-delete triggers and storage policies, and that none of its tables is in the `supabase_realtime` publication, and fails, changing nothing, if any of them is off. You can apply it again at any time until migration 0005 is applied, which it refuses to run after, and 0002 at any time. A project that took an earlier version of this file is brought up to date by applying it again. It also adds three triggers to Storage's `storage.objects`, which count uploads for the limits below: Supabase allows triggers on that table, and no index. Once it is applied, migrations 0001 and 0003 refuse to run. Check the result:

```sql
select version, applied_at from threatlint_private.schema_version;
-- 0004 | <when you applied it>
```

### Connections and settings (migration 0005)

Migration 0005 keeps what an organization has configured: its connections to GitHub, trackers, scanners and model providers, their saved secrets, and its settings. Administrators change the connections; analysts and viewers see them, and no page shows a secret. Threatlint no longer shows or changes the settings: what was saved stays in the database and is not used. When an administrator or analyst uses a connection, their computer receives its secrets ([Saved tokens](#saved-tokens-the-credential-service)). Apply it after 0004, as the `postgres` role, the same way: paste [0005_threatlint_organization_data.sql](migrations/0005_threatlint_organization_data.sql) into the SQL editor, call the MCP's `apply_migration`, or `psql --single-transaction -v ON_ERROR_STOP=1 -f 0005_threatlint_organization_data.sql`. Without 0004 it refuses and changes nothing. It ends with the same checks as 0004, and you can apply it again at any time until migration [0009](#the-organizations-model-migration-0009) is applied, which it refuses to run after. A project that took an earlier version of this file is brought up to date by applying it again; do that, and then apply [0006](#triage-decisions-migration-0006), before the Threatlint release that needs them is out. Until then, administrators of such a project see no list of the tokens to replace after someone leaves, or one without the people who were made a viewer. Once it is applied, 0004 refuses to run, and `schema_version` has a second row, `0005`.

The database holds no key. It accepts a secret only already encrypted, and keeps nothing of one that was replaced or removed, or whose organization was deleted, but who set it and when. A database backup made before that still holds the encrypted secret, so revoke a leaked secret at the service it belongs to.

After you remove someone or make them a viewer, or someone who joined through GitHub leaves the GitHub organization, **Settings → Integrations** lists for administrators the secrets that person's computer received and that are still in use. Create a new one at the service and revoke the old one there, then save the new one in Threatlint. Removing a connection in Threatlint does not revoke its token. The list leaves out what was replaced or removed since; to see everything a person's computer received, also for an address that changed:

```sql
select p.login, r.name as connection, s.name as secret, c.received_at, s.ended_at
from threatlint_private.integration_secret_receipts c
  join threatlint_private.integration_secrets s on s.id = c.secret_id
  join threatlint_private.integrations i on i.id = s.integration_id
  join threatlint_private.integration_revisions r
    on r.integration_id = i.id and r.revision = i.revision
  join threatlint_private.people p on p.github_id = c.github_id
where p.login = 'octocat'
order by c.received_at;
```

### Saved tokens: the credential service

Until this is set up, an organization can save its connections but no tokens, passwords or keys. The credential service is one Edge Function, `threatlint-credentials`. It holds the key that encrypts them, and the database holds only the encrypted text, so neither is enough alone. You need the [Supabase CLI](https://supabase.com/docs/guides/local-development/cli/getting-started), signed in (`supabase login`) as someone who may deploy to the project, and this repository.

1. Apply migration 0005, as above.
2. Make a key: 32 random bytes, in base64. Write it to a file outside the repository, so that it stays out of your shell history:

   ```sh
   node -e "require('node:fs').writeFileSync(process.argv[1], 'THREATLINT_CREDENTIALS_KEY=' + require('node:crypto').randomBytes(32).toString('base64') + '\n', { flag: 'wx', mode: 0o600 })" ../threatlint-credentials.env
   ```

3. Store it in the project, then deploy the function, both from the root of this repository, with your project's reference for `<ref>`:

   ```sh
   supabase secrets set --env-file ../threatlint-credentials.env --remote=<ref>
   supabase functions deploy threatlint-credentials --remote=<ref> --workdir deploy --use-api
   ```

   Each command names the project and asks before it changes anything: answer `y`, as Enter alone means no. Go on only when both have reported success.

   `--use-api` bundles the function at Supabase, so you need no Docker. These are the options of CLI 3.8; an older CLI without `--remote` takes `--project-ref <ref>` instead.

4. Keep the key in your password manager and delete the file. Without the key, every saved token has to be entered again.

Leave the function's JWT verification on, which is the default. In Threatlint, load **Settings → Integrations** again: the token fields can be filled in now.

**Change the key.** Put the new one in `THREATLINT_CREDENTIALS_KEY` and the old one in `THREATLINT_CREDENTIALS_PREVIOUS_KEYS` (several are separated by commas), and set both. New tokens use the new key; older ones stay readable while their key is listed. After a leak, revoke the tokens at their services too: a new key does not protect a copy that somebody already has.

If someone put a token or password into a field that is no secret, such as the username, or into the connection's name, every member can read it, also after the field was corrected or the connection removed: **History** keeps what it was. Revoke it at the service it belongs to first; removing it here does not make it safe again. Then have an administrator correct the field, or remove the connection, and find the connection's id and the field:

```sql
select i.id, r.name as connection, f.name as field, i.deleted_at
from threatlint_private.integrations i
  join threatlint_private.organizations o on o.id = i.org_id
  join threatlint_private.integration_revisions r
    on r.integration_id = i.id and r.revision = i.revision
  join threatlint_private.integration_fields f on f.integration_id = i.id
where o.slug = 'acme'
group by i.id, r.name, f.name
order by r.name, f.name;
```

Run this in the SQL editor, with `<connection id>` and `<field>` replaced (`name` for the connection's name), in one transaction. It turns the triggers that keep earlier values unchanged off and on again, and changes what that field was before; every row stays. What a connection has now stays too, unless it was removed:

```sql
begin;
alter table threatlint_private.integration_fields disable trigger integration_fields_append_only;
alter table threatlint_private.integration_revisions disable trigger integration_revisions_append_only;
update threatlint_private.integration_fields f set value = 'Redacted'
from threatlint_private.integrations i
where i.id = '<connection id>' and f.integration_id = i.id and f.name = '<field>'
  and (f.revision < i.revision or i.deleted_at is not null);
update threatlint_private.integration_revisions r set name = 'Redacted'
from threatlint_private.integrations i
where i.id = '<connection id>' and r.integration_id = i.id and '<field>' = 'name'
  and (r.revision < i.revision or i.deleted_at is not null);
alter table threatlint_private.integration_revisions enable always trigger integration_revisions_append_only;
alter table threatlint_private.integration_fields enable always trigger integration_fields_append_only;
commit;
```

Database backups made before still hold the text for their retention period.

### Triage decisions (migration 0006)

Migration 0006 keeps what an organization decided about the findings of its reports: the decision, who made it and when, the reason and the evidence. Administrators and analysts decide; viewers read. Apply it after 0005, as the `postgres` role, the same way: paste [0006_threatlint_organization_decisions.sql](migrations/0006_threatlint_organization_decisions.sql) into the SQL editor, call the MCP's `apply_migration`, or `psql --single-transaction -v ON_ERROR_STOP=1 -f 0006_threatlint_organization_decisions.sql`. Without 0005 it refuses and changes nothing. It ends with the same checks, and `schema_version` then has a row `0006`. You can apply it again at any time, and 0005 until [0009](#the-organizations-model-migration-0009) is applied, and a project that took an earlier version of either is brought up to date by that.

Reasons and quotes of evidence may hold source code. They are stored as they are, like the reports ([why](organizations-contract.md#what-is-stored-as-it-is)), and a decision is never changed or deleted. Someone who writes a secret into one has to revoke it at the service it belongs to.

### Found counts (migration 0007)

Migration 0007 counts in how many reports of an organization a finding was found: `found_count`, a column of `threatlint_private.found_findings`. It is 1 the first time and goes up by one for each other report that has the finding again. Publishing a report again does not count twice, and deleting a report takes its findings back. Members see it as **Times found** in **Findings** and as metrics in **Metrics**. [The contract](organizations-contract.md#13-found-counts-migration-0007) says which finding is the same one.

Apply it after 0006, as the `postgres` role, the same way: paste [0007_threatlint_found_counts.sql](migrations/0007_threatlint_found_counts.sql) into the SQL editor, call the MCP's `apply_migration`, or `psql --single-transaction -v ON_ERROR_STOP=1 -f 0007_threatlint_found_counts.sql`. Without 0006 it refuses and changes nothing. It counts the reports that are there already, and nobody can publish or delete a report while it runs. `schema_version` then has a row `0007`. You can apply it and 0006 again at any time, and 0005 until [0009](#the-organizations-model-migration-0009) is applied; it then works every count out again.

It keeps a SHA-256 hash of each finding's workspace, rule (or title) and file, which no API role can read. A hash can confirm a guess of what it was made from. After you removed the texts of a deleted report [as below](#deleted-reports), replace its hashes too, in one transaction, with `<org_id>` and `<report id>` replaced. Every row stays:

```sql
begin;
alter table threatlint_private.finding_keys disable trigger finding_keys_append_only;
update threatlint_private.found_findings c
set finding_key = encode(sha256(convert_to(gen_random_uuid()::text, 'UTF8')), 'hex')
where c.org_id = '<org_id>' and c.found_count = 0 and c.finding_key in (
  select k.finding_key from threatlint_private.finding_keys k
  where k.org_id = c.org_id and k.report_id = '<report id>'
);
update threatlint_private.finding_keys k
set finding_key = encode(sha256(convert_to(gen_random_uuid()::text, 'UTF8')), 'hex')
where (k.org_id, k.report_id) in (
  select r.org_id, r.id from public.threatlint_reports r
  where r.org_id = '<org_id>' and r.id = '<report id>' and r.deleted_at is not null
);
alter table threatlint_private.finding_keys enable always trigger finding_keys_append_only;
commit;
```

### Members of a GitHub organization (migration 0008)

With this, an organization in Threatlint can be connected to one GitHub organization. Everybody who is a member there gets in when they sign in to the desktop app, without an invitation, as an administrator unless the person who connects it chooses a lower role. Somebody who leaves the GitHub organization loses the access again. The web app keeps its own organizations and does not use this.

It has three parts: migration 0008, a GitHub App that you register once for the whole project, and the Edge Function `threatlint-github`, the only place that holds the App's private key. The App can read who is a member of an organization that installed it, and nothing else: no code, no repository. It is neither the OAuth App of [GitHub sign-in](#9-github-sign-in-in-the-desktop-releases) nor the App that connects repositories ([docs/github-app.md](../../docs/github-app.md)); do not reuse either.

**Apply the migration.** Apply it after 0007, as the `postgres` role, the same way: paste [0008_threatlint_github_access.sql](migrations/0008_threatlint_github_access.sql) into the SQL editor, call the MCP's `apply_migration`, or `psql --single-transaction -v ON_ERROR_STOP=1 -f 0008_threatlint_github_access.sql`. Without 0007 it refuses and changes nothing, and so it does after 5 seconds when the project is too busy: apply it again. `schema_version` then has a row `0008`. Use 0005, 0006 and 0007 from the same version of this repository when you apply them again: earlier copies refuse to run after 0008. 0005 can be applied again until [0009](#the-organizations-model-migration-0009) is. Until the function below is set up too, members notice nothing.

**Register the App.** On GitHub, as an owner of the organization that is to own the App. Choose one without an IP allow list (see **IP allow lists** below):

1. Click your profile picture, **Your organizations**, then **Settings** next to that organization, and in the sidebar **Developer settings → GitHub Apps → New GitHub App**.
2. Fill in the form:

   | Field | Enter |
   |---|---|
   | GitHub App name | A name of at most 34 characters that no other App has, such as `Threatlint for Acme`. The owners who install it see it. |
   | Homepage URL | The address of your Threatlint page or repository |
   | Callback URL, Setup URL | Leave empty |
   | Request user authorization (OAuth) during installation, Enable Device Flow | Off |
   | Webhook → Active | Off |
   | Permissions → Organization permissions → Members | **Read-only** |
   | Every other permission | **No access** |
   | Where can this GitHub App be installed? | **Any account**, so that other organizations can install it. **Only on this account** is enough if only the organization that owns the App will use it. |

3. Click **Create GitHub App** and note the **App ID**, a number, on the page that opens. The Client ID does not work here.
4. Open **Credentials → Key pairs** in the App's sidebar and click **New key** (in older versions of the page: **Private keys → Generate a private key**). The browser downloads a `.pem` file. Move it out of any repository.

**Store the App's ID and key, and deploy the function.** You need the Supabase CLI, signed in, as for the [credential service](#saved-tokens-the-credential-service). Run all of it from the root of this repository.

1. Write both values to a file outside the repository, with your App ID and the path of the `.pem` file in place of the two in angle brackets. The command puts the key on one line, in base64:

   ```sh
   node -e "const fs = require('node:fs'); const [id, pem, out] = process.argv.slice(1); fs.writeFileSync(out, 'THREATLINT_GITHUB_APP_ID=' + id + '\nTHREATLINT_GITHUB_APP_PRIVATE_KEY=' + fs.readFileSync(pem).toString('base64') + '\n', { flag: 'wx', mode: 0o600 })" "<App ID>" "<path of the .pem file>" ../threatlint-github.env
   ```

2. Store them in the project, then deploy the function, with your project's reference for `<ref>`:

   ```sh
   supabase secrets set --env-file ../threatlint-github.env --remote=<ref>
   supabase functions deploy threatlint-github --remote=<ref> --workdir deploy --use-api
   ```

   Each command names the project and asks before it changes anything: answer `y`, as Enter alone means no. Go on only when both have reported success.

3. Delete `threatlint-github.env` and the `.pem` file. You need no copy: if the key is ever lost, make a new one.

Leave the function's JWT verification on, which is the default. The function takes the project's address and secret key from Supabase itself; you set neither.

**Check it.** In the desktop app, signed in as an administrator of an organization who did not join it through GitHub, open **Settings → Roles & access**. The block **GitHub organization** appears, and its install link opens the page of your App on GitHub. Then connect an organization you own: install the App there, enter its name and connect it. Let another member of it sign in, and look at what was recorded:

```sql
select at, actor, org_id, kind, subject_github_id, role, reason
from threatlint_private.events
where kind like 'github\_%' or kind in ('member_joined', 'member_left_github')
order by id desc limit 50;
```

If the block does not appear, the function or the migration is missing, or the function cannot use its settings: an App ID that is not a number, a key that is not a whole PEM file, or a key that GitHub no longer takes. What the function itself writes to its log (**Edge Functions → threatlint-github → Logs**) names no person, token or key, so it does not say which of these it is.

The repository's tests run the function against a GitHub and a database in memory. These steps cannot be tested there and have not been run on a real project yet: registering and installing the App, `supabase secrets set`, the deployment, JWT verification in front of the function, and the answers of the real GitHub. Try them on a throwaway project with a GitHub organization of your own before you use this one. If one of your organizations has an IP allow list, try that too, beside one without: install the App in both and see that the members of the other one still get in.

**What members notice.**

- They are matched by their GitHub account number. Outside collaborators, people whose invitation on GitHub is still open and billing managers do not get in.
- Who joined through GitHub as an administrator can do what administrators do, except delete the organization, change the connection to GitHub, or make somebody an administrator who did not join through GitHub. At least one administrator who was added or invited, or who created the organization, always stays.
- Somebody whom an administrator removed, or who left or declined, is not let in again by signing in; an administrator can invite them. A role that an administrator set stays, too.
- Memberships are checked while members use the desktop app. An organization's people who left GitHub are found within minutes while somebody there is online. Access that nobody confirmed for an hour pauses until GitHub confirms it again; when GitHub was asked and does not answer, it goes on for up to 24 hours. A pause removes nobody.
- When an owner uninstalls or suspends the App on GitHub (**organization Settings → GitHub Apps → Configure**), everybody who joined through it loses the access. After a suspension ends they get in again at their next check; after an uninstall the organization has to be connected again. The people who were added or invited stay.
- When somebody left, **Settings → Integrations** lists the tokens their computer received, as after a removal ([Connections and settings](#connections-and-settings-migration-0005)).

**A GitHub organization that is connected elsewhere.** A GitHub organization is connected to one Threatlint organization at a time. If somebody connected yours to another one, uninstall the App on GitHub, install it again and connect: that ends the other connection and the access of everybody who joined through it.

**IP allow lists.** An organization on GitHub that has an IP allow list refuses requests from other addresses, also those of an installed App. Supabase Edge Functions have no fixed addresses by default, so such an organization cannot be connected, and one that turns the list on later has its automatic memberships paused. **Settings → Roles & access** then says that GitHub does not let Threatlint read the members. Invite the people of such an organization instead; do not ask its owners to open the list for all addresses.

The organization that owns the App should have no IP allow list either: GitHub can then refuse the list of the App's installations, for which the function asks as the App. The function asks for each connected organization's installation alone in that case, at most once in 5 minutes for each running copy of the function, or again when GitHub refuses a question about its members. That takes more requests; when less than half of the App's are left, they are kept for the organizations with members to check. The members of an organization whose own installation GitHub refuses too are paused after a while, and its administrators see that GitHub does not let Threatlint read the members.

**Change the key.** Do this after a leak at once, and whenever you like: GitHub's keys do not expire, and an App can have several.

1. Make a new key on the App's page, as above, and leave the old one there.
2. Write the file again with the new key and run the `supabase secrets set` command above. Answer `y` when it asks, as Enter alone means no, and go on only when it has reported success. The function needs no new deployment.
3. After a few minutes, check that **Settings → Roles & access** still shows the block, and that **Check for invitations** in the organization's menu finishes without a message that GitHub could not be asked. Then delete the old key on the App's page, and the two files.

After a leak, delete the old key right after step 1 (GitHub does not delete an App's only key). Until the new one is stored, nobody new gets in and nobody is removed.

**Another App.** Keep the App you have. A connection belongs to the App it was made with: if you set the ID of another one, the function no longer asks about the connections made before, the memberships they gave pause, and each organization has to disconnect and connect again.

**Turn it off.** For one organization, an administrator who did not join through GitHub disconnects it in **Settings → Roles & access**, or an owner on GitHub uninstalls the App. For the whole project, delete the function in the Dashboard (**Edge Functions → threatlint-github**), then remove the stored values: `supabase secrets unset THREATLINT_GITHUB_APP_ID THREATLINT_GITHUB_APP_PRIVATE_KEY --remote=<ref>`. GitHub does not delete an App's only key: to make it useless, make a new one there, delete the old one, and delete the downloaded file. From then on nobody joins through GitHub, and within an hour the memberships that came from it pause. Nobody is removed, and people who were added or invited notice nothing. The connections stay recorded: deploy the function again with a new key, and the memberships continue. Leave migration 0008 applied. Do not delete the App itself on GitHub unless this is to end for good, as a new App means connecting every organization again.

### The organization's model (migration 0009)

Migration 0009 lets an administrator choose which model an organization reviews with: in **Settings → Integrations**, a connection to a model service names its model, and one of these connections is the organization's choice. Every member sees it. Each person can still use a model of their own.

Apply it after 0008, as the `postgres` role, the same way: paste [0009_threatlint_organization_model.sql](migrations/0009_threatlint_organization_model.sql) into the SQL editor, call the MCP's `apply_migration`, or `psql --single-transaction -v ON_ERROR_STOP=1 -f 0009_threatlint_organization_model.sql`. Without 0008 it refuses and changes nothing. If the project took an earlier version of 0005, apply the current 0005 first: 0005 refuses to run once 0009 is applied, because it would bring back functions that 0009 replaced. It ends with the same checks, and `schema_version` then has a row `0009`. You can apply it, 0006, 0007 and 0008 again at any time. It changes no connection and chooses nothing.

Until it is applied, no model can be chosen for the organization, and everything else works as before. The choice ends when its connection is removed, is turned off, or loses its model or its key, and no other connection takes its place. Threatlint releases from before 0009 do not know the model of a connection: when an administrator saves a model connection with one, its model is lost, and so is the choice. Update every administrator's app first.

To see who chose what, and when:

```sql
select m.set_at, p.login, r.name as connection, f.value as current_model
from threatlint_private.organization_models m
  join threatlint_private.people p on p.github_id = m.set_by
  left join threatlint_private.integrations i on i.id = m.integration_id
  left join threatlint_private.integration_revisions r
    on r.integration_id = i.id and r.revision = i.revision
  left join threatlint_private.integration_fields f
    on f.integration_id = i.id and f.revision = i.revision and f.name = 'model'
where m.org_id = '<org_id>'
order by m.id desc;
```

### Sign-in with GitHub only

A person is their GitHub account, and an account that can also sign in another way is refused (`not_signed_in`). Supabase links a GitHub sign-in to an existing user with the same verified email address, so a member of this library who signs in with GitHub keeps their email sign-in too. Remove the other sign-in methods of every user who has GitHub; the users and everything else stay:

```sql
delete from auth.identities i
where i.provider <> 'github'
  and exists (select 1 from auth.identities g where g.user_id = i.user_id and g.provider = 'github');
```

A GitHub name that holds an at sign (`@`, or its full-width or small form), such as an email address or a handle like `Jane (@jane.doe)`, is never stored: the member keeps the name stored before, if any, or is shown by their GitHub login.

### Deleted reports

A report deleted in Threatlint keeps its row, so a Workbench never publishes it again, and nothing of it is cleared: every version it had keeps its texts (title, label, source label, workspace, summary, quality notes, conversion note, upload record and local record), its findings and its file records, and the report keeps the time of its last publish. What a published version says never changes, so no publish rewrites an earlier version. No member reads a deleted report's texts: the library answers it only as a deleted id. Supabase's database backups also hold these texts for their retention period.

To remove the texts of one deleted report, for example one published with a secret in it, find its organization's id and its id:

```sql
select r.org_id, r.id, v.title from public.threatlint_reports r
  join public.threatlint_report_versions v
    on v.org_id = r.org_id and v.report_id = r.id and v.version = r.version
  join threatlint_private.organizations o on o.id = r.org_id
where o.slug = 'acme' and r.deleted_at is not null;
```

Then run this in the SQL editor, with `<org_id>` and `<report id>` replaced, in one transaction. It turns the triggers that keep versions and findings unchanged off and on again, and changes the versions and findings of a deleted report only; every row stays:

```sql
begin;
alter table public.threatlint_report_versions disable trigger threatlint_report_versions_append_only;
alter table public.threatlint_findings disable trigger threatlint_findings_append_only;
update public.threatlint_report_versions v
set title = 'Deleted report', label = '', source_label = '', workspace = '', summary = '',
  quality = '{}', conversion_note = '', upload = null, local = null
where (v.org_id, v.report_id) in (
  select r.org_id, r.id from public.threatlint_reports r
  where r.org_id = '<org_id>' and r.id = '<report id>' and r.deleted_at is not null
);
update public.threatlint_findings f
set title = '', body = '', evidence = '[]', rule = '', cwe = '', scanner = '', location = null,
  fingerprint = '', disposition = ''
where (f.org_id, f.report_id) in (
  select r.org_id, r.id from public.threatlint_reports r
  where r.org_id = '<org_id>' and r.id = '<report id>' and r.deleted_at is not null
);
alter table public.threatlint_findings enable always trigger threatlint_findings_append_only;
alter table public.threatlint_report_versions enable always trigger threatlint_report_versions_append_only;
commit;
```

Its files are under `<org_id>/<report id>/` in the `threatlint-reports` bucket: delete any left there in **Storage**.

### Connect the web gateway

The migration creates the Postgres role `threatlint_gateway` without a login. A web gateway connects as this role. It can call the gateway functions (`public.threatlint_gw_*`) and nothing else: no table, no file, and no bypass of row level security. The desktop app never uses it.

1. Connect with psql as `postgres` and set the role's password:

   ```text
   \password threatlint_gateway
   ```

   psql asks for the password twice and sends only its hash. Use a long random value, such as the output of `openssl rand -base64 33`. Avoid `alter role … password '…'` in the SQL editor: the editor keeps the statement, password included, in its history.

2. Allow it to log in:

   ```sql
   alter role threatlint_gateway login connection limit 20;
   ```

3. Give the gateway the **Session pooler** connection string from the project's **Connect** dialog, with the user `postgres.<project ref>` changed to `threatlint_gateway.<project ref>` and your password in place of `[YOUR-PASSWORD]`:

   ```text
   postgresql://threatlint_gateway.abcdefghijklmnopqrst:<password>@<pooler host>:5432/postgres
   ```

   This string is a secret. Keep it only in the gateway server's environment.

To cut the gateway off, run `alter role threatlint_gateway nologin;`. New connections are refused at once; restart the gateway to end the ones already open. To rotate the password, set a new one (step 1), update the gateway, then restart it.

### Limits and organizations

The limits live in one row of `threatlint_private.settings`. The defaults: 200 reports and 500 MiB for each organization, 2,000 reports and 2 GiB for each person across all their organizations, 10 organizations per creator (3 a day), 500 members and 200 pending invitations per organization, 100 additions per organization an hour, 500 new organizations and 5,000 new people a day across the project, and 20 GiB of uploads a day. A person's own limits leave out the reports of organizations that someone else created and that they left, were removed from or only view now. They count the reports of organizations the person created also after deleting the organization: nobody can delete those reports any more, so if they fill a person's quota, only you can make room, by raising `person_report_quota` or `person_byte_quota`. The 10 organizations count deleted ones that ever held a report. Change one with, for example:

```sql
update threatlint_private.settings set members_per_org = 1000;
```

Migration 0005 adds three to the same row: `integrations_per_org` (50 connections), `config_changes_per_org_per_day` (200 changes of connections and settings, and choices of the organization's model) and `changes_per_group` (100,000 such changes in all, as each keeps a row). Migration 0006 adds `decisions_per_org_per_day` (5,000 triage decisions), and `changes_per_group` bounds all decisions of an organization too; one person may record a third of either. It also limits the room that decisions take, as none is ever deleted: `decision_bytes_per_org` (500 MiB), `decision_bytes_per_person` (100 MiB in all organizations together) and `decision_bytes_per_report` (48 MiB, of which one person may use a third). A usual decision counts 3 to 5 KiB: its bytes, and 512 for each row it may add, two for each finding. Nothing frees this room, so raise a limit when somebody who triages a lot reaches it. A decision that the first form of 0006 recorded, before these limits, counts nothing. Migration 0008 adds `github_links_per_project` (200 connected GitHub organizations), `github_links_per_person` (3 made by one person) and `daily_new_github_links` (20 new ones a day across the project, of which one person may make a third; those disconnected again count too).

To stop people creating organizations, set `organizations_enabled = false`. Existing organizations keep working.

Anyone with a GitHub account can create an organization, so the default is low, and reports arrive by themselves as members work: raise both quotas for each organization you know, before it fills.

```sql
update threatlint_private.organizations
set report_quota = 1000, byte_quota = 5368709120
where slug = 'acme';
```

Suspend an organization so that nobody can publish to it (members still read; `suspended_at = null` ends it):

```sql
update threatlint_private.organizations set suspended_at = now() where slug = 'acme';
```

Nothing published is deleted, so what every version keeps is bounded as well: a person may have ten times their report quota in reports, deleted ones included, `person_history_rows` findings and file records of every version (a million unless you change it), and texts of every version and of its findings up to ten times their byte quota; the texts of every version of an organization's reports and of their findings may take up to ten times its byte quota. One member's share of an organization's bound, the texts of every version of their reports there and of their findings, deleted ones included, is twice its byte quota, a fifth of the bound, so no one member (a hostile one, or one whose GitHub account was taken over) can fill it and stop the others publishing there. Every new version counts its texts, with findings or without, as they are stored: every text and jsonb column of the version and of its findings (the ids, title, label, source label, workspace, summary, conversion note, quality notes, upload and local records, and each finding's texts and evidence) at its stored size, compressed or not, which the database knows without reading the texts. The quotas above still measure a report's current version as the Workbench does. Publishing an earlier version again adds nothing. A publish past one of these bounds is refused (`ownerRows` or `scopeRows`); a report deleted or republished, or a member removed, frees none of it. Only you can free them: raise `person_report_quota`, `person_history_rows` or `person_byte_quota` in `threatlint_private.settings` for a person's bounds, or an organization's `byte_quota` (above), which raises each member's share too. Redacting deleted reports ([Deleted reports](#deleted-reports)) frees the bytes of their texts, not their rows.

Uploads stop for organizations on the default quotas, or with either quota lowered, once the project has stored three quarters of the day's upload allowance, so the last quarter stays for organizations with a quota you raised above the default and neither lowered below it. This compares with the current defaults: if you lower a default below a quota you set to throttle an organization, lower that organization's quota too.

These allowances are counted as files come and go. After a restore, or anything else that changed `storage.objects` with triggers off, count them again:

```sql
select threatlint_private.recount_uploads();
```

`minimum_client` will name the oldest desktop release that may open organizations (null: any version). The database answers it to clients, but **no release enforces it yet**, so setting it has no effect today:

```sql
update threatlint_private.settings set minimum_client = '1.4.0';
```

Every change made through the desktop app or the web gateway (to organizations, members, invitations, reports, connections and settings) is recorded in `threatlint_private.events`; changes you make in the SQL editor (settings, quotas, suspensions, a redaction) are not:

```sql
select at, actor, org_id, kind, subject_github_id, role, reason
from threatlint_private.events order by id desc limit 50;
```

## 9. GitHub sign-in in the desktop releases

Threatlint Desktop requires a sign-in, and carries this project so that members need no `org.json` of their own and sign in with GitHub. Each push to `main` that changes something under `web/` publishes a desktop build that every self-updating install takes at its next launch. The project comes from the repository's Actions settings ([Turn it on](#turn-it-on)). Until they are set, the release fails and installs keep the build they have: an app without a project could not be used by anybody. The member guide is [docs/shared-library.md](../../docs/shared-library.md).

How the release does it: the step **Team library project (org.json)** of `desktop-release.yml` (and of `desktop-build.yml`, which never runs it for a pull request) runs `web/scripts/write-bundled-org.cjs`. Only while the repository variable `THREATLINT_SUPABASE_SIGN_IN` is `github` does it write `build-assets/org.json`, with `supabaseUrl`, `supabasePublishableKey` and `"supabaseSignIn": "github"`. The release runs it with `--require`, so it fails while the variable is unset; `desktop-build.yml`, whose builds are not published, then goes on without a project. It refuses a URL that is not a `https://<project>.supabase.co` origin and a key that is not a publishable key (`sb_publishable_…`), and fails the build rather than ship either. The release then runs `web/scripts/check-bundled-org.cjs`, which asks the project for its public sign-in settings and fails unless the project answers, takes the key, has GitHub sign-in on and takes new people. For a library of members that keeps sign-ups off, set the repository variable `THREATLINT_SUPABASE_MEMBERS_ONLY` to `1`: the check then accepts that. Releases publish only from `main` of this repository.

### Phase 0 results

Before the switch, the checks of the GitHub sign-in run against a throwaway project, never this one, with fresh local folders and a local build (no release is dispatched for them, and no `THREATLINT_SUPABASE_*` repository variable or secret is set). Record each result in the last column; where the expected result says "Record", write down what happened.

| # | Check | Expected result | Result |
|---|---|---|---|
| 1 | `GET /auth/v1/health` | `version` is v2.171.0 or later (the loopback redirect rule) | Passed: v2.200.0 |
| 2 | Open `/authorize?provider=github&redirect_to=http://127.0.0.1:<port>/auth/github/callback/<22 characters>&code_challenge=<43 characters>&code_challenge_method=s256` with Redirect URLs empty, without `apikey` | 302 to `github.com/login/oauth/authorize`; after consent, 302 to exactly `http://127.0.0.1:<port>/auth/github/callback/<nonce>?code=<uuid>` | Passed: 302 to GitHub; after the approval, 302 to exactly the listener's callback with `?code=<uuid>` and nothing else. The last redirect reached `127.0.0.1` when a click on a page started the sign-in; see 15 |
| 3 | The same with `http://localhost:<port>/…` | Lands on the Site URL (Supabase's silent fallback), not on `localhost` | Passed, from the stored redirect: Supabase kept the Site URL as the sign-in's redirect (`auth.flow_state.referrer`), not `localhost`. Not followed in a browser, so the landing itself was not seen |
| 4 | `POST /auth/v1/token?grant_type=pkce` without, then with, `apikey` | Without: 401 from the gateway. With: 200 with `access_token`, `refresh_token`, `expires_at`, `user.identities[0].provider` = `github`, `user.identities[0].id` = the numeric GitHub account number, and `provider_token` present | Passed: without, 401 "No API key found in request"; with, 200 with every listed field, `identities[0].id` the GitHub account number, `provider_token` present (and `provider_refresh_token`, as the OAuth app expires user tokens by default) |
| 5 | The exchange again with the same code; then with a wrong verifier; then with a code older than 5 minutes | 404 `flow_state_not_found`; 400 `bad_code_verifier`; 422 `flow_state_expired` | Passed: 404 `flow_state_not_found`; 400 `bad_code_verifier`, after which the same code was still redeemed with the right verifier; 422 `flow_state_expired` for a code 6 minutes 50 seconds old |
| 6 | Cancel on GitHub's consent page | `?error=access_denied&error_description=…` with no `error_code` | Passed: `?error=access_denied&error_description=The+user+has+denied+your+application+access.`, no `error_code` |
| 7 | A GitHub account whose primary email is unverified | `?error=access_denied&error_code=provider_email_needs_verification` (or `server_error` or `over_email_send_rate_limit`). Record whether `auth.users` and `auth.identities` rows remain | Passed, with a company-managed GitHub account whose email GitHub reports as unverified: `?error=access_denied&error_code=provider_email_needs_verification&error_description=Unverified+email+with+github.+A+confirmation+email+has+been+sent+to+your+github+email`. A user remains, with its GitHub identity, unconfirmed and never signed in, and Supabase sent that address a confirmation email. Once the link in that email had been opened, the same account signed in (23), although GitHub still reported its email as unverified (see the note after the table) |
| 8 | Sign-ups off, a new GitHub user | `?error=access_denied&error_code=signup_disabled` | Passed: `?error=access_denied&error_code=signup_disabled&error_description=Signups+not+allowed+for+this+instance` (repeated in the fragment, with `sb=`), and no user was created: the project's first user dates from the next sign-in, with sign-ups on |
| 9 | Wait more than 5 minutes at GitHub, then approve | The browser lands on the Site URL with `error_code=bad_oauth_state`; Threatlint is not reached | Passed: the Site URL with `?error=invalid_request&error_code=bad_oauth_state&error_description=OAuth+state+has+expired`; the listener received nothing |
| 10 | `threatlint_sync_me` for a GitHub-only user; for a user with email and GitHub; on a project without 0004 | `{person:{githubId,…},organizations,canCreate,lastOrgId,retrySoon}`; 403 `{code:'42501', message:'not_signed_in: …'}`; 404 `PGRST202` | Passed: GitHub only, 200 `{person:{githubId,login,name},organizations:[],canCreate:true,lastOrgId:null,retrySoon:false}`; the same user with an email identity added in SQL (then removed), 403 `{code:'42501', message:'not_signed_in: sign in to Threatlint with GitHub'}`; without 0004 (before any migration, and after 0001 to 0003), 404 `PGRST202` |
| 11 | `GET /auth/v1/settings` with `apikey` | `external.github` is true when GitHub is on, and false otherwise | Passed: with GitHub on, `external.github` true; with GitHub turned off and saved, false, and `GET /auth/v1/authorize?provider=github` answered 400 JSON, `validation_failed` "Unsupported provider: provider is not enabled", with no redirect. Turned on again (the client ID and secret stay stored), true, and `/authorize` again answered 302 to GitHub; a sign-in completed after that (15: Safari launched by the link, the code redeemed) |
| 12 | Sign in twice a few minutes apart, then refresh. Record `identities.last_sign_in_at`, `identities.updated_at`, `users.last_sign_in_at` and the JWT's `amr` | `last_sign_in_at` unchanged after the second sign-in; `updated_at` moves at the second sign-in and not at the refresh | Passed: through three sign-ins, the identity's `last_sign_in_at` kept the first one's time; `updated_at` moved at each sign-in (at the callback) and not at a refresh; `users.last_sign_in_at` moved at the code exchange only; `amr` is `[{method:'oauth', timestamp:<exchange>}]`, unchanged by a refresh |
| 13 | `prompt=select_account` on `/authorize` | GitHub shows its account picker | Passed: GitHub's account choice ("Signed in as …" or "Use a different account"); after Continue the code reached the callback. Supabase passes `prompt` on to GitHub |
| 14 | Reuse the previous refresh token more than 10 seconds after a rotation | 400 `refresh_token_already_used`, and the session ends | **Differs.** The previous refresh token, reused 12 and 23 seconds after its rotation (past the 10-second reuse interval): 200 both times; at 12 seconds it was answered with the current refresh token, which went on working. A token two rotations old: 400 `refresh_token_already_used`, but the session does not end: the current refresh token and the first access token go on working. ("Detect and revoke potentially compromised refresh tokens" on, reuse interval 10 seconds; this version issues 12-character refresh tokens.) A sign-out does end it for every copy: after `logout?scope=local`, the refresh token gets 400 `refresh_token_not_found` and the access token 403 `session_not_found`. Threatlint never reuses a token of its own: its session module alone holds it, runs one refresh at a time and saves each rotated pair before using it. Its Sign out ends the session at the project (`logout?scope=local`), but on `refresh_token_already_used` it signs out on this computer only (it does not call `logout`), so another holder of the session keeps it; and a copy that rotated only once is never noticed, because the previous token is answered with the current one. The owner accepted this on 22 December 2026 (see the note after the table) |
| 15 | Chrome, Edge, Firefox and Safari follow the local start link's 302 to https, and the redirect from https back to `http://127.0.0.1` | The callback page loads with no block or prompt (Chrome's Local Network Access is not yet known to allow it for a top-level navigation) | Partly run, on a Mac: passed in Chrome 159, Edge 149, Safari 27.3 and Dia (Chromium 159, the Mac's default browser) when the link reached a running browser, and in Safari, Chrome 159 and Edge 159 when the link launched it (below; Edge at the third try); Dia was not tried that way. Firefox was not installed, and the owner chose to skip it. In each, a sign-in started by a click (a local page's link, GitHub's sign-in where it asked, then Authorize) reached `http://127.0.0.1:<port>/auth/github/callback/…`. Then, with the app already approved there and the browser running, the operating system opened a local start link in that browser (`open -a <browser>`; the desktop app's `shell.openExternal` hands its link to the default browser the same way, but the desktop app itself was not used here; in 18 it opened its own link in Dia, running, and the sign-in came back). The link answered as the Workbench's does: a 302 to the authorize URL as the Workbench builds it before this computer has had a sign-in (after one it adds `prompt=select_account`, and GitHub shows its account choice, 13). With no click, the browser ran through Supabase and GitHub and reached the callback in 2 to 7 seconds, and each code redeemed (200). So these browsers do not stop it; whether the stop seen earlier in the test tool's embedded Chromium was the tool's or that Chromium's is not known, and a member's sign-in never runs there. In the click case, Edge was not running, and the `open -a` that launched it came up without the local page; opened again while running, it loaded it. When a member's browser drops the link this way, the desktop app now offers **Open it again** in its waiting dialog once the link has gone unused for 10 seconds (added after this run, not tried in that Edge). Later Safari and Edge were quit and the start link launched each, with no click: Safari reached the callback in 6 seconds and the code redeemed; Edge loaded the link this time, but GitHub showed its Reauthorization required page (see the note after the table), so it did not come back. Later that day the start link launched Chrome and Edge (by then 159), both closed before: Edge reached the callback in 3 seconds, Chrome in 45 (what it showed meanwhile was not seen, so a click cannot be ruled out), and both codes redeemed |
| 16 | Threatlint Desktop: quit after a launch | `<userData>/Cookies` holds no `threatlint_launch` row | Passed: `npm --prefix web run test:desktop` checks it: after the quit, `Cookies` and `Cookies-journal` hold no `threatlint_launch` row |
| 17 | A fresh install, and an install updated from an 18 December build, both taking a local build pointed at the throwaway: run `web/scripts/write-bundled-org.cjs` with `SIGN_IN=github` and the throwaway's URL and key, then `electron-builder`; put the archive and a hand-made `desktop-latest.json` on a private https mirror; point each test install at it with `THREATLINT_UPDATE_URL`, on a test machine or operating-system account | Both installs show the welcome dialog once, and the 18 December install's account folder is moved back or kept, as [Profiles and saved settings](../../docs/profiles.md) describes | As expected on 22 December in what was tried, on one Mac (Apple silicon) and one macOS account. Unsigned arm64 zips of `e1a29fab` and `a1b2cb33` were built there with the release's stamp, `org.json` and `electron-builder` steps (dependencies installed without their install scripts), and the mirror ran on `localhost`. Each install had its own home folder and was started with switches that set its data folder, accept the mirror's self-made certificate and use Chromium's mock keychain. The accounts' data was made by the older build's own code, not by signing in. **Fresh:** the welcome dialog showed; after **Continue without signing in** it did not show at the next launch. **Updated, one account:** the older build downloaded the new one, replaced itself and restarted; the welcome dialog showed once; the account's folder became the app's folder again, the one from before the sign-in was kept beside it, and both reports opened. **Updated, two accounts:** the same update, and the welcome dialog showed once; the app stayed on the folder from before the sign-in and listed only its report; both account folders stayed unchanged where they were, and a message window opened over the app, whose text was not read or answered. Not tried: the installer and macOS's prompt for a downloaded app, clearing a saved team library sign-in when folders are kept, signing in from these builds, Windows and Linux |
| 18 | `npm start` on the same computer as the desktop app | Both sign in independently; neither uses the other's sign-in file | Passed, on a Mac, with one GitHub account: `npm start` and the desktop app (run from source, with Chromium's mock keychain) signed in beside each other, each in the folder it uses by default, but under a fresh test folder in place of the home folder. The desktop app started signed out while `npm start` was signed in, and each kept its sign-in in its own `shared-library.json` (mode 0600; `npm start`'s sealed with the `secrets.key` beside it, the desktop's through Electron's `safeStorage`). `npm start`'s file did not change when the desktop app signed in, nor the desktop's when `npm start` signed out; after that sign-out the desktop app was still signed in, also after a restart |
| 19 | `/authorize` with no challenge and `redirect_to=threatlint://127.0.0.1/x` | Record whether Supabase redirects there with `#access_token=…` (the loopback residual) | Recorded: accepted. Supabase kept `threatlint://127.0.0.1/x` as the sign-in's redirect (`auth.flow_state.referrer`), so a finished sign-in would be sent there; whether with `#access_token=…` was not seen. Not followed in a browser, which would hand the address to the operating system |
| 20 | `/authorize` with no challenge and `redirect_to=http://127.0.0.2:<port>/`, and again with `http://[::1]:<port>/` | Record whether both are accepted (the loopback residual) | Recorded: both accepted, kept as the redirect (`auth.flow_state.referrer`), as is `http://127.0.0.1:<port>/auth/github/callback/…` with no challenge. Not followed in a browser |
| 21 | Start `/authorize` in browser 1 with challenge X and a listener's `redirect_to`; open the resulting GitHub authorize URL in browser 2, where the app is already authorized | Record whether it completes without a prompt, the code reaches the listener, and X's verifier redeems it (the loopback residual) | Recorded: it completes with no prompt, the code reaches the listener, and X's verifier redeems it (200) |
| 22 | Sign-ups off, Email on: an existing email user signs in with a GitHub account whose verified primary email matches | Record whether the GitHub account is linked to the same user, with no `signup_disabled` | Not run: needed only for a library that keeps the email code beside GitHub (0001 with Email on; see [Turn it on](#turn-it-on), step 2) |
| 23 | Through the local stub, then the throwaway: another GitHub account mints a code with a member's challenge and delivers it to that member's callback | Threatlint shows `Continue as @<other>?`, and nothing is stored until Continue | Passed. With the member's own account, through the throwaway, `npm start` asked `Continue as @<login>?` with the name and account number, and stored nothing (no `shared-library.json`) until Continue. With a second GitHub account, signed in to another browser, which opened the start link of a sign-in that `npm start` had begun: it asked `Continue as GitHub account <number>?` with that account's name, stored nothing before the answer, and after Not me stayed signed out with nothing stored. It showed the number, not `@<other>`, because Threatlint did not accept that account's username then (see the note after the table). Against the local stub, `web/tests/github-sign-in-browser-smoke.cjs` (run by CI's browser smoke tests) checks the question, Not me and Continue for the stub's own account |

These results come from a throwaway project on Supabase Auth v2.200.0 (read on 21 December, not again on the 22nd) on 21 and 22 December 2026: GitHub on with its own OAuth App, sign-ups on (off for check 8), Site URL set and no Redirect URLs, migrations 0001 to 0003 and then 0004 applied in the SQL editor. The PKCE checks used a local listener at a loopback callback; 16 used `npm --prefix web run test:desktop`; 18 and 23 used `npm start` with fresh folders, and 18 the desktop app from source too; 17 used packaged builds of the desktop app; 15 used the browsers installed on a Mac. On 14 (the previous refresh token still works after the 10-second reuse interval and is answered with the current one; an older one gets 400 but ends nothing; of what was tried, only a sign-out ended the session, and the session time-box and inactivity timeout of step 3 of [Turn it on](#turn-it-on) were not tried, as they need a paid plan), the owner decided on 22 December 2026 to accept that a copied refresh token keeps its session until it is signed out or the member is removed. Limiting sessions as step 3 describes stays recommended where the plan offers it. Still to run before the switch: only 22, if the library keeps the email code. 15 is done, without Firefox.

Checks 7 and 23 used a company-managed GitHub account (Enterprise Managed Users), which showed two things:

- **Usernames with an underscore.** A managed account's username ends in an underscore and its company's short code, such as `mona-cat_octo`. Threatlint and migration 0004 refused it then, so 23 showed the account number instead. They accept it since; a project that took 0004 before that takes the change when you apply 0004 again.
- **Unverified email.** GitHub reported the managed account's email as unverified, so Supabase refused its first sign-in and sent it a confirmation email; opening that email's link was enough, although GitHub went on reporting the email as unverified. Threatlint now says so, instead of only asking the person to verify the address on GitHub. The library must be able to send that email: see step 2 of [Turn it on](#turn-it-on).

After repeated sign-ins with the same OAuth App during this run, GitHub showed "Reauthorization required" for the OAuth App ("an unusually high number of requests"); approving it again carried on with the sign-in. It showed again on the 22nd, in Edge, after nine sign-ins between 07:26 and 07:49 UTC.

### Move to the permanent project

**The desktop releases use the project of these checks.** On 24 December 2026 the owner chose it for them: 0004 was applied again and 0005 for the first time, both as they were on `main`, and Email was turned off. On 25 December, before the release that uses them, 0005 was applied again (it had changed: the tokens to replace after someone leaves), then 0006 for the first time ([Connections and settings](#connections-and-settings-migration-0005), [Triage decisions](#triage-decisions-migration-0006)), and the [credential service](#saved-tokens-the-credential-service) was set up; 0006 and the service were brought up to date once more before the release, as the review of that release had changed them. On 26 December 0007 was applied ([Found counts](#found-counts-migration-0007)), and later that day 0008 and 0009 ([Members of a GitHub organization](#members-of-a-github-organization-migration-0008), [The organization's model](#the-organizations-model-migration-0009)); the GitHub App and the function of 0008 were not set up with them. Another project needs the same before you merge a commit under `web/` that ships them, as installed apps take the release at their next launch. Without 0006 nobody can record a decision on a finding while an organization is open, and without the service no token can be saved for an organization. So do not delete it, pause it or turn GitHub off there: nobody could sign in to the desktop app. It still holds the two users of the checks. On Supabase's free plan a project with little activity is paused, so move it to a paid plan before people depend on it.

To move to another project later (such as the one that already holds your library and the web gateway's organizations and invitations), set that one up the same way. No data moves: members sign in again, and their organizations and shared reports stay in the project of the checks.

1. Wait for the release that supports organizations, for the desktop app and for any web gateway that uses the project: 0004 replaces the library that earlier releases use (see [Organizations](#8-organizations-migration-0004)).
2. Back up the permanent project's database.
3. Follow [Turn it on](#turn-it-on), steps 1 to 3, on the permanent project, with a GitHub OAuth App of its own: an OAuth App has one callback URL, so the throwaway's cannot serve both.
4. Apply 0004 there ([Apply it](#apply-it)), then [0005](#connections-and-settings-migration-0005), [0006](#triage-decisions-migration-0006), [0007](#found-counts-migration-0007), [0008](#members-of-a-github-organization-migration-0008) and [0009](#the-organizations-model-migration-0009), and set up the [credential service](#saved-tokens-the-credential-service) with a key of its own. If organizations let in the members of a GitHub organization, deploy the function of 0008 too; both projects can use the same Threatlint GitHub App, and each organization connects again. Check that `schema_version` says 0004 to 0009, that the `new_slug` query answers as described, and that the web gateway's organizations and invitations are still there.
5. Read `GET /auth/v1/settings` with the publishable key: `external.github` true, `external.email` false and `disable_signup` false.
6. Sign in once from the desktop app against the permanent project before the switch (step 4 of [Turn it on](#turn-it-on)), then make the switch.
7. Only once every install has taken that release, delete the throwaway project and its GitHub OAuth App, and any local file that holds the throwaway's URL or key.

### Turn it on

Only after the release with GitHub sign-in is out, every Phase 0 check passed, except 19 to 22, whose expected result is only a record (22 only for a library that keeps the email code), and 14, which differs and which the owner accepted (see the note after the table):

1. Create a GitHub OAuth App for this project: Authorization callback URL `https://<project>.supabase.co/auth/v1/callback`, Device Flow off. Keep its client secret in your team's password manager.
2. **Authentication → Sign In / Providers:** GitHub on, with that app's client ID and secret; **Confirm email** on; anonymous sign-ins and manual linking off. For this library of members (0001), keep **Allow new users to sign up** off, so only existing members can sign in (Supabase links a GitHub account to the user whose email is its verified primary email), and keep Email on for members who keep the email code. With migration 0004, sign-ups on and Email off, and run the clean-up of [Sign-in with GitHub only](#sign-in-with-github-only) before you apply 0004.
   **Authentication → Emails → SMTP Settings:** with migration 0004 (sign-ups on), set up your own mail server if anyone signs in with an account whose email GitHub reports as unverified, as it did for the company-managed account of check 7. Supabase then lets the person in only once they open the link of a confirmation email, and its built-in mail server [sends only to members of your Supabase organization, two messages an hour](https://supabase.com/docs/guides/auth/auth-smtp). Anyone else is refused (`email_address_not_authorized`). In the source of Supabase Auth v2.200.0, sending this email does not depend on the Email provider, so it also goes out with Email off, as a trial on 25 December 2026 showed. Try one such account before the switch. A mail server does not help in two cases, by the same source: with sign-ups off (0001), a GitHub account that has no user here yet is refused with `signup_disabled` and no email is sent; and when another user of the project already has the address, such as one made by the email code or by a web gateway, Supabase sends nothing and the person must verify the address at GitHub. (That refusal saves a second user, without an email, for the GitHub account, so removing only the first user does not bring the email.) Before the switch, look in **Authentication → Users** for such users.
3. **Authentication → URL Configuration:** the Site URL your web app uses, and no Redirect URLs (Threatlint's loopback address needs none; remove any `localhost` or `**`).
   **Authentication → Sessions**, where your Supabase plan offers it: time-box user sessions and set an inactivity timeout. A sign-in that another program on a member's computer catches through the loopback address ([Limits](../../docs/shared-library.md#limits)) otherwise lasts until it is signed out or the member is removed.
4. In the repository, **Settings → Secrets and variables → Actions:** the variable `THREATLINT_SUPABASE_URL` (the project URL) and the secret `THREATLINT_SUPABASE_PUBLISHABLE_KEY` (the publishable key: a secret only so it is masked in the public build logs). For this library of members (0001, sign-ups off), also the variable `THREATLINT_SUPABASE_MEMBERS_ONLY` set to `1`; with migration 0004, leave it out. Then, last, the variable `THREATLINT_SUPABASE_SIGN_IN` set to `github`. The release fails until the URL, the key and the method are set and the project takes sign-ins as step 2 says, so set them before you merge a commit under `web/`.
5. Merge a commit that changes something under `web/`. An installed app updates only to a build of a different commit, so running the workflow again on the same commit reaches nobody. With migration 0004, make it the commit that changes the default sign-in method (`DEFAULT_SIGN_IN` in `web/lib/shared-library/config.cjs`) from `email` to `github`: `npm start` and other runs from a source checkout never read the release's `org.json`, and the email code cannot work once Email is off.
6. Check that the `desktop-latest` release has new assets, and that an installed app offers **Continue with GitHub** on its login page at its next launch.

`.deb` installs and company builds that do not update themselves keep their build until they are reinstalled.

### Turn it off

The desktop app cannot be used without a sign-in, so there is no setting that turns this off. Deleting the variable `THREATLINT_SUPABASE_SIGN_IN` only makes the next release fail: nothing is published, and installs keep the build and the project they have.

To go back to an app that works without a sign-in, change the code first: publish a build that does not require one (`requireSignIn` in `web/desktop/main.cjs`, the login page in `web/public/shared-library.js`, and `--require` in `desktop-release.yml`), and delete the variable in the same step. If you turn GitHub sign-in off at the project, or delete the project, before that build is out, people who are signed in go on until their sign-in ends, and nobody can sign in after that. So keep the project running, with GitHub on, until that build has reached everybody. With that build, members' GitHub sign-ins stay on their computers, unused, until the project is configured again. Never revert the GitHub sign-in change itself to turn it off: a build from before it does not know a stored GitHub sign-in, and when a later build takes it up again, it can share reports saved meanwhile.

### Keys in repository settings

Only the publishable key belongs in the repository, and only as the Actions secret above. A secret key (`sb_secret_…`) or service-role key that was ever placed in a repository variable must be rotated: create a new one in **Project Settings → API Keys**, revoke the old one, and delete the variable. The release step refuses both, but a variable is not masked: its value is printed in the log of every workflow run that passes it to a step.

## Troubleshooting

| A member sees | Cause and fix |
|---|---|
| "… has no account in this library" | No user with that email: step 3. |
| "Your account is not confirmed yet" | The user was invited, or created without Auto Confirm: delete and recreate it, step 3. |
| "The code is wrong or has expired, or a mail link scanner used it" | The template still has a link (step 2), or the code expired: request a new one. |
| "Too many requests" | Supabase's Auth rate limits: wait, or raise the email limit with custom SMTP (step 0). |
| "… you are not a member of this library yet" | The user exists but has no `threatlint_members` row: step 3, item 2. |
| A report stays unpublished with a quota message | The member or library is at a quota (step 7): delete reports that are no longer needed. |
| "… counting the … you deleted" (migration 0004: "… counting deleted ones …") | The member has 20,000 rows with their deleted reports: purge old deleted reports (step 7, Deleted reports). With migration 0004, deleted reports are never purged (the purge is refused) and the member may have ten times `person_report_quota` reports, deleted ones included: raise `person_report_quota` in `threatlint_private.settings` (step 8, [Limits and organizations](#limits-and-organizations)). |
| "… findings and files of yours …" (migration 0004) | The member's findings and file records of every version, deleted reports included, reached `person_history_rows` (step 8, [Limits and organizations](#limits-and-organizations)): raise `person_history_rows` in `threatlint_private.settings`. Redacting deleted reports does not free it, as their rows stay. |
| "… of your reports, deleted ones included … one person may keep" (migration 0004) | The texts of every version the member published, in every organization and deleted reports included, reached ten times `person_byte_quota` (step 8, [Limits and organizations](#limits-and-organizations)): raise `person_byte_quota` in `threatlint_private.settings`, or redact the member's deleted reports ([Deleted reports](#deleted-reports)). |
| "… one member may keep there" (migration 0004) | The texts of every version the member published in that organization, deleted reports included, reached their share, twice its byte quota (step 8, [Limits and organizations](#limits-and-organizations)): raise the organization's `byte_quota`, which raises every member's share, or redact the member's deleted reports there ([Deleted reports](#deleted-reports)). |
| "… of this organization's reports …" (migration 0004) | The texts of every version of the organization's reports, deleted ones included, reached ten times its byte quota (step 8, [Limits and organizations](#limits-and-organizations)): raise the organization's `byte_quota`, or redact deleted reports there ([Deleted reports](#deleted-reports)). |
| "… you already keep … reports across your organizations", "… this organization already holds … reports", "… would take your reports past …" or "… would take this organization past …" (migration 0004) | A quota on the current versions of live reports (step 8, [Limits and organizations](#limits-and-organizations)): members delete reports they no longer need, or you raise `person_report_quota` or `person_byte_quota` in `threatlint_private.settings`, or the organization's `report_quota` or `byte_quota`. The reports of an organization the person created and deleted keep counting toward their own quotas, and only raising those makes room for them. |
| "Verification failed: … is in the supabase_realtime publication" (migration 0004) | A table of 0002 or 0004 is in Realtime's publication: take it out (`alter publication supabase_realtime drop table <table>`) and apply 0004 again (step 8, [Apply it](#apply-it)). |
