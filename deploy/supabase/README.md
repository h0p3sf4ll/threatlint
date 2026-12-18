# Supabase project for the team report library

Signed in, Threatlint Desktop (and the Workbench run with `npm start`) publishes each member's reports to one shared library in a Supabase project. Every member sees everyone's findings and reports and can download them as Markdown, PDF or Word. Only a report's owner can change or delete it. The member guide is [docs/shared-library.md](../../docs/shared-library.md). This page is for the **library owner**: the person who creates and runs the Supabase project.

How it works:

- Members sign in with an email one-time code (Supabase Auth). Only the Workbench's local server talks to Supabase. The page never sees a token.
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

You can apply each again at any time. The third only replaces its function, which keeps its grants.

The repository's tests apply all three migrations, in order and twice, to a real PostgreSQL database with Supabase's API roles, `auth` and `storage` stubbed as a project has them ([web/tests/helpers/supabase-pg.cjs](../../web/tests/helpers/supabase-pg.cjs)), and check the row level security, the functions (the agent filter of the third included) and the Workbench against them. CI runs them on every pull request and on pushes to `main` and `feature/**` branches (the **PostgreSQL tests** job of [tests.yml](../../.github/workflows/tests.yml)). To run them yourself, set `THREATLINT_TEST_DATABASE_URL` to a superuser URL of a throwaway PostgreSQL on this machine (for example `postgres://postgres@127.0.0.1:5432/postgres`) and run `npm --prefix web test`; without it these tests are skipped.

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

A threatlint:// setup link cannot set or change these values. A project URL on a custom domain must be listed in `THREATLINT_SUPABASE_ALLOWED_HOSTS` (comma separated). Then members sign in from **Settings → General → Team library** ([docs/shared-library.md](../../docs/shared-library.md)).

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

## Troubleshooting

| A member sees | Cause and fix |
|---|---|
| "… has no account in this library" | No user with that email: step 3. |
| "Your account is not confirmed yet" | The user was invited, or created without Auto Confirm: delete and recreate it, step 3. |
| "The code is wrong or has expired, or a mail link scanner used it" | The template still has a link (step 2), or the code expired: request a new one. |
| "Too many requests" | Supabase's Auth rate limits: wait, or raise the email limit with custom SMTP (step 0). |
| "… you are not a member of this library yet" | The user exists but has no `threatlint_members` row: step 3, item 2. |
| A report stays unpublished with a quota message | The member or library is at a quota (step 7): delete reports that are no longer needed. |
| "… counting the … you deleted" | The member has 20,000 rows with their deleted reports: purge old deleted reports (step 7, Deleted reports). |
