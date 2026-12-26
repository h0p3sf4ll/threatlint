# PostgreSQL for the web gateway

With `THREATLINT_DATABASE_URL` set, the hosted gateway keeps its state in PostgreSQL:

- the shared report library: the findings and reports of every member of a company, which all members of that company can browse;
- the gateway's own records: identities, organizations, company access and integration settings.

Without it, the gateway keeps the same data in files under `THREATLINT_WEB_STATE_DIR`, as before. The desktop Workbench never uses PostgreSQL.

Either way, one gateway serves the data: with files, one gateway per state directory; with PostgreSQL, one gateway per database (see [One gateway per database](#one-gateway-per-database)). Several gateways behind a load balancer are not supported.

The URL is for the gateway only. The gateway removes it from its own environment at startup. It never passes the URL, a connection or a PostgreSQL credential to a profile worker, in process or Docker mode. Workers hand their reports to the gateway over the loopback worker connection; only the gateway writes to the database.

These steps use PostgreSQL 14 or later on the gateway host (Ubuntu packages shown). A managed PostgreSQL service also works if it requires TLS and accepts connections only from the gateway host.

## Install and bind to loopback

```sh
sudo apt-get install -y postgresql
sudo -u postgres psql --no-psqlrc -c 'SHOW listen_addresses' -c 'SHOW password_encryption'
```

Expect `localhost` and `scram-sha-256`. If either differs, set them in `/etc/postgresql/<version>/main/postgresql.conf`:

```conf
listen_addresses = 'localhost'
password_encryption = scram-sha-256
```

In `/etc/postgresql/<version>/main/pg_hba.conf`, allow the gateway role to reach only its own database over loopback with a password. Put these lines above any broader `host` rule:

```conf
# TYPE  DATABASE    USER        ADDRESS        METHOD
host    threatlint  threatlint  127.0.0.1/32   scram-sha-256
host    threatlint  threatlint  ::1/128        scram-sha-256
```

Keep the default `local all postgres peer` line so the administrative commands below work. Restart PostgreSQL after changing `listen_addresses` (`sudo systemctl restart postgresql`); a `pg_hba.conf` change needs only `sudo systemctl reload postgresql`. Never open port 5432 in the firewall.

## Create the role, database and schema

From the release checkout, as the PostgreSQL superuser:

```sh
sudo -u postgres psql --no-psqlrc --set ON_ERROR_STOP=1 --file /opt/threatlint/current/deploy/postgres/provision.sql
sudo -u postgres psql --no-psqlrc -c '\password threatlint'
```

`provision.sql` creates the `threatlint` login role, the `threatlint` database and a `threatlint` schema owned by the role, and sets the role's `search_path` to it. The role is not a superuser and cannot create databases, roles or other schemas. It can be run again safely.

`\password` prompts for the password twice and sends only its SCRAM hash, so the password is never written to the server log or your shell history. Use a long random value, for example `openssl rand -base64 32 | tr -d '/+='`.

## Configure the gateway

Add the URL to `/etc/threatlint-web/web.env` (mode 0640, owner root, group threatlint-web):

```dotenv
THREATLINT_DATABASE_URL=postgres://threatlint:<password>@127.0.0.1:5432/threatlint
```

Percent-encode `@ : / ? # %` in the password.

### A database on another host

For a managed or remote server, require TLS and verify the server: add `sslmode=verify-full` and give the server's CA certificate with `sslrootcert`:

```dotenv
THREATLINT_DATABASE_URL=postgres://threatlint:<password>@db.example.net:5432/threatlint?sslmode=verify-full&sslrootcert=/etc/threatlint-web/postgres-ca.pem
```

```sh
sudo install -o root -g threatlint-web -m 0640 provider-ca.pem /etc/threatlint-web/postgres-ca.pem
```

The file must be readable by the `threatlint-web` service user. With `sslrootcert`, the gateway trusts only that CA for the database, and the host name in the URL must match the server certificate.

Node.js does not use the operating system's certificate store: a CA installed with `update-ca-certificates` has no effect, and `sslmode=verify-full` alone verifies against Node's built-in public CA list only. A provider's private server CA (as most managed PostgreSQL services use) therefore fails with `self-signed certificate in certificate chain` or `unable to get local issuer certificate` unless it is given with `sslrootcert`. Instead of `sslrootcert`, you can add the CA to every TLS connection of the gateway with a drop-in (`sudo systemctl edit threatlint-web`):

```ini
[Service]
Environment=NODE_EXTRA_CA_CERTS=/etc/threatlint-web/postgres-ca.pem
```

### A Supabase database

The gateway can also keep its database in a Supabase project. Use the same model as `provision.sql`: a dedicated login role that owns a `threatlint` schema, with that schema as the role's `search_path`, and nothing in `public`. On Supabase that schema sits in the project's `postgres` database, next to the Data API's schemas, so keep the API's roles out of it. `provision.sql` itself expects a superuser and a database of its own. Supabase gives you neither, so run these statements instead, in `psql` connected as `postgres` (Connect dialog → **Session pooler** or **Direct connection**):

```sql
CREATE ROLE threatlint LOGIN NOINHERIT CONNECTION LIMIT 24;
-- postgres may create the schema for the role only as a member of it.
GRANT threatlint TO postgres;
CREATE SCHEMA IF NOT EXISTS threatlint AUTHORIZATION threatlint;
-- The Data API's roles (and every other role) never reach the gateway's tables.
REVOKE ALL ON SCHEMA threatlint FROM PUBLIC, anon, authenticated;
ALTER ROLE threatlint SET search_path = threatlint;
-- Supavisor drops the statement_timeout the gateway sends when it connects; the role keeps it.
ALTER ROLE threatlint SET statement_timeout = '30s';
\password threatlint
```

Never add `threatlint` to **Project Settings → Data API → Exposed schemas**, and never create the gateway's tables in `public`. Check the result:

```sql
SELECT has_schema_privilege('anon', 'threatlint', 'USAGE') AS anon,
       has_schema_privilege('authenticated', 'threatlint', 'USAGE') AS authenticated;
-- f | f
```

The gateway holds session advisory locks (its one-gateway-per-database lock and its migration lock), so it needs a connection that keeps one PostgreSQL session per client:

- **Session pooler** (port 5432 on the pooler host shown in the Connect dialog), with the user `threatlint.<project ref>`:

  ```dotenv
  THREATLINT_DATABASE_URL=postgres://threatlint.<project ref>:<password>@<pooler host>:5432/postgres?sslmode=verify-full&sslrootcert=/etc/threatlint-web/supabase-ca.pem
  ```

- **Direct connection** (`db.<project ref>.supabase.co:5432`, user `threatlint`). The direct host has only an IPv6 address unless the project has the IPv4 add-on, so use it only from a host with IPv6.

Both port-6543 endpoints are unsupported: the Supavisor transaction pooler and the dedicated PgBouncer. They hand each transaction to any server session, so the gateway's session locks and settings would not hold.

The session pooler gives each client its own server connection, up to the project's pool size. The gateway holds at most 11 connections, and during a restart the old and new gateway briefly overlap. Set **Database → Settings → Connection pooling → Pool Size** to at least 2 × 11 plus headroom for anything else you connect, for example 24.

Verify the server with the project's CA certificate. Download it from **Database → Settings → SSL Configuration**, install it as `/etc/threatlint-web/supabase-ca.pem` as shown above, and give it with `sslrootcert`, or with `NODE_EXTRA_CA_CERTS`. Turn on **Enforce SSL on incoming connections**. Under **Network Restrictions**, allow only the gateway host's addresses.

Supabase takes its own daily backups. To also take your own, run `pg_dump --schema=threatlint` over the same URL (see [Back up and restore](#back-up-and-restore)).

### Start the gateway

With PostgreSQL on the gateway host, start the gateway after it. Create a systemd drop-in with `sudo systemctl edit threatlint-web`:

```ini
[Unit]
Wants=postgresql.service
After=postgresql.service
```

Then `sudo systemctl restart threatlint-web`.

At startup the gateway:

1. Takes the state lock (`gateway.lock` in `THREATLINT_WEB_STATE_DIR`). If another gateway is serving that directory, it stops here, before it touches the database.
2. Connects and takes the database's gateway lock (see [One gateway per database](#one-gateway-per-database)).
3. Applies any missing schema migrations, each in its own transaction, under an advisory lock. Migrations only add tables, columns and indexes. Applied migrations are listed in the `schema_migrations` table.
4. Imports the gateway records it has on disk (identities, organizations, company access and integration settings) into the `documents` table: on the first start, every file; later, only a file that is new, or one that changed since its import when an administrator confirms it (see [Files changed after the import](#files-changed-after-the-import)). It records each import (the file's SHA-256 and modification time) in `documents_imports`. The record files themselves are never changed; keep them until you have checked the migration and taken a database backup.
5. Starts serving.

If the database cannot be reached yet (connection refused or timed out, the server starting up or out of connections, or the gateway lock still held), the gateway logs each attempt and tries again after 1, 2, 4, … up to 30 seconds, for up to 5 minutes (`THREATLINT_DATABASE_WAIT_SECONDS`, 0 to 3600, default 300). So a gateway that starts during a database restart or a short maintenance window connects once the database is back. If the time runs out, or the failure is one that waiting cannot fix (a wrong password, a missing database or schema, a failed migration, a refused import), it prints the reason (never the URL or password), releases the state lock and exits with status 1. systemd then restarts it after 5 seconds (`Restart=on-failure`). A start that fails at once five times within a minute hits the unit's start limit and systemd stops retrying: fix the cause, then run `sudo systemctl reset-failed threatlint-web && sudo systemctl start threatlint-web`. A stop request while the gateway waits ends the wait at once.

Encryption key files (such as `integration-management.key` under each company's management folder) and the state lock (`gateway.lock`) always stay in `THREATLINT_WEB_STATE_DIR`.

`GET /healthz` reports the database:

```json
{ "status": "ok", "database": "ok", "documents": "ok" }
```

It answers 503 with `"status": "degraded"` when the database does not answer within two seconds, or the gateway lost its database lock and has not taken it back yet, or another gateway took it over (`"database": "unavailable"`), or a gateway record is waiting to be saved again after a failed write (`"documents": "retrying"`). `scripts/update-app-server.sh` treats a 503 as a failed update and rolls back, so check the database before updating.

## Changes while the database is unavailable

The gateway serves its records (sign-ins, company members and roles, integration settings) from memory and saves every change to the database as soon as it is made. It saves only on the connection that holds its [database lock](#one-gateway-per-database). If saving fails, it keeps the change in memory and saves it again with backoff (from 0.25 up to 30 seconds), logs each failure, and `/healthz` reports `"documents": "retrying"`.

A sign-out, a role change and a member removal are answered only once the database has saved them, after up to 5 seconds of saving and retrying. If the database has not confirmed the change by then, the gateway answers `503` (`"code": "database_unavailable"`, `Retry-After: 5`) with a message that says so, for example:

```text
The role change is in effect on this gateway. The database has not confirmed it yet: the gateway keeps saving it, and if the gateway restarts before it is saved, the change is undone. Check again in a few seconds.
```

The change is not taken back: a signed-out session and a removed member's sessions stay ended and a changed role stays in force on this gateway (a sign-out also clears the browser's cookie, and a removal still removes the member from the Auth0 organization), and the gateway keeps saving the change in the background. Only a restart before it is saved undoes it.

A sign-out is the exception to the `503`: it is answered as done, with `"saved": false` and the same message as `"warning"`, for example `{"ok": true, "saved": false, "warning": "You are signed out on this gateway. The database has not confirmed it yet: ..."}`. So is an administrator who removes themselves, which signs them out (`{"removed": true, "signedOut": true, "saved": false, "warning": "..."}`). The session is ended and the cookie cleared either way, and the browser goes on to end the sign-in at Auth0 only after a successful answer; a `503` would leave that sign-in open, so that the next person at a shared computer could continue it. Only a restart before the sign-out is saved brings the session back, for whoever still holds its cookie. When a new member is added with a role, their role is saved before Auth0 is asked to make them a member; if the database does not confirm it within the 5 seconds, the member is not added and the answer is `503` with `The member was not added: ...`. Other changes (a sign-in, integration settings) are answered right away and saved behind the answer.

The gateway refuses every change to its records with status `503` (`The database is unavailable; nothing was changed. Try again shortly.`) and changes nothing, so that signing in, signing out, changing a member's role, removing a member and saving integration settings fail instead of reporting a change that the database cannot store:

- from the moment the lock connection is lost until the lock is taken back. A PostgreSQL restart, crash or failover ends that connection, so the gateway refuses changes from the very first one after the database went down;
- from the first failed save until a save succeeds again;
- once a change has waited 15 seconds without being saved (a save that is slow to answer, or a large one over a slow link, below).

Records can still be read.

The gateway checks the lock connection every 2 seconds, and counts it as lost when a check gets no answer within 5 seconds. When nothing runs on that connection, the check is a `SELECT 1` on it. The connection answers one statement at a time, so while a save runs on it, the gateway instead asks PostgreSQL whether the lock connection's session still holds the lock, on one more connection that it keeps for this check alone (`application_name` `threatlint-web-lock-check`). A check therefore never waits behind a save, nor behind other traffic that keeps the gateway's pool busy, such as report library downloads, and a large save over a slow link is never cut short by a check. The gateway opens that check connection when it takes the lock and keeps it, so a server that later refuses new connections (the role's or the server's connection limit reached by other clients, a changed password or `pg_hba.conf`) still answers the check. If the check connection has to be opened again meanwhile and PostgreSQL refuses or resets it, the check is inconclusive, not a lost lock: the gateway keeps the lock and the save, and logs `The database lock could not be confirmed while a save ran on the lock connection` once; the lock connection's own errors and the save's time limit (below) still end it. The lock counts as lost when a check gets no answer within 5 seconds, when the `SELECT 1` on an idle lock connection fails in any way, or when a check during a save finds the database unreachable (a connection or query that timed out, no route to its host or network) or finds that the lock connection's session no longer holds the lock. A database that stops answering altogether (a network partition, a stopped or hung server) and a lock session that PostgreSQL ended are noticed within about 7 seconds. A lock connection that breaks in the middle of a save while PostgreSQL still holds its session is noticed once PostgreSQL ends that session, within about 90 seconds (the keepalives in [One gateway per database](#one-gateway-per-database)). PostgreSQL answers the check from memory, so a server that still answers but cannot finish a save (a stalled disk) is not noticed by it: changes are refused once a change has waited 15 seconds, and the save is given up at its time limit (below) and tried again.

A change accepted before the problem shows is held in memory and saved when the database answers again; a sign-out, role change or member removal in that window is answered as above. It is lost only if the gateway stops or crashes before it is saved:

- On `systemctl stop` or `restart`, the gateway keeps trying to save until 75 seconds after it was asked to stop, and gives up then even if the database still has not answered. It then logs `NOT SAVED:` with the records that were not saved, for example `management/organizations/<sha256>/access.json` (a company's members and roles) or `identities.json` (sign-ins and sessions), closes its database connections (waiting at most 10 more seconds) and exits with status 1, all inside the unit's 90-second `TimeoutStopSec`. Repeat those recent changes once the database is back.
- A crash or `SIGKILL` loses the held changes without a message.

So check `/healthz` and the database before restarting a gateway that reports `"documents": "retrying"` or `"database": "unavailable"`.

A save on the lock connection has a time limit of 35 seconds plus one second for every 16 KB it sends; PostgreSQL's own 30-second statement limit does not apply to that connection. The largest record, a company's integration settings with their tracked findings, can reach about 7 MB, which gets about 8 minutes, so a save is not cut short above about 128 kbit/s. A save that reaches its limit is given up together with its connection; the gateway takes the lock again on a new connection and saves again. Later changes wait for the save that runs, so a large save over a slow link holds them up: once a change has waited 15 seconds, further changes are refused until it is saved, which for a 7 MB record happens below about 4 Mbit/s between the gateway and the database. At startup, and when it has taken a lost lock back, the gateway reads all its records within about 30 seconds (the pool's statement and query limits), so a database on another host needs a link of at least about 2 Mbit/s for records that large.

The gateway opens at most 11 connections: a pool of 10, one of which holds the lock, and the lock check's own. `provision.sql` limits the `threatlint` role to 24, which leaves room for a gateway that restarts while PostgreSQL still holds the sessions of its previous run.

## One gateway per database

The gateway serves its records from a snapshot taken at startup and saves whole records, so two gateways on the same tables would overwrite each other's changes (members removed on one would come back from the other). Each gateway therefore holds a PostgreSQL session advisory lock for its whole life, on a connection of its own, keyed to its schema, and saves its records only on that connection. A second gateway that starts on the same database and schema waits for it (as for a database that is not reachable yet), then exits with:

```text
The PostgreSQL database could not be prepared: Another Threatlint gateway is using this database (schema threatlint). Only one gateway may use a database: ...
```

Stop the other gateway, or give each gateway its own database (or schema) and its own state directory. Gateways in different databases or schemas do not affect each other.

A gateway that stops cleanly frees the lock at once. If a gateway host loses power or its network, PostgreSQL ends its session (and frees the lock) within about 90 seconds, because the gateway sets short TCP keepalives on that connection; the restarted gateway waits that out. To free it sooner, end the stale session as the superuser:

```sh
sudo -u postgres psql --no-psqlrc threatlint -c "SELECT pg_terminate_backend(pid) FROM pg_locks WHERE locktype = 'advisory' AND classid = 720430191 AND objsubid = 2 AND granted AND database = (SELECT oid FROM pg_database WHERE datname = current_database())"
```

Run that only when no gateway is meant to be running on this database.

If a running gateway loses the connection that holds its lock (PostgreSQL restarted or failed over, the session was ended, or the lock connection stopped answering its 2-second check), it refuses changes to its records (see [Changes while the database is unavailable](#changes-while-the-database-is-unavailable)) and takes the lock back in the background, after 1, 2, 4, … up to 30 seconds. Before it saves anything again, it checks that no record changed in the database meanwhile. If another gateway holds the lock by then, or a record changed, the gateway logs

```text
This gateway lost its database lock and another gateway holds it now. It refuses every change from now on and stops, ...
```

(or names the records that changed), then stops with status 1 without saving anything more. systemd starts it again, and the new start loads the records from the database, or waits for the other gateway as above. So a gateway never saves over records that another gateway changed, and stops serving its stale copy at its next attempt to take the lock back; find and stop the other gateway.

## Files changed after the import

Once its records are in the database, the gateway no longer reads or writes their files. If the gateway then runs from the files again (a rollback to a release without PostgreSQL support, as `scripts/update-app-server.sh` does after a failed health check, or a restart with `THREATLINT_DATABASE_URL` unset), that run starts from the files as they were at the import, without any change made in the database since, and its own changes go only to the files.

When the database is used again, the gateway compares each file with the SHA-256 and the modification time recorded at its import, and with its database copy. It imports nothing and refuses to start, naming the records (look in `journalctl -u threatlint-web`; after a failed update the script has rolled back, and the reason is in the failed start's lines), whenever a file changed:

- The file is unchanged: the database copy is used.
- Both the file and the database copy changed since the import:

```text
The PostgreSQL database could not be prepared: Gateway records changed both in the database and in their files under /var/lib/threatlint-web since the files were imported: identities.json. ...
```

- The file changed but is not newer than the imported file, as a file restored from an older backup with its times is. Importing it would undo later changes (a member removed before the import would be back):

```text
The PostgreSQL database could not be prepared: Gateway record files under /var/lib/threatlint-web differ from the files imported into the database but are not newer than them: management/organizations/<sha256>/access.json. They were probably restored from an older backup; ...
```

- The file changed and is newer, and the database copy did not change. The gateway cannot tell whether it ran from that file in between, or whether an older copy was restored without its times (`cp` without `-p`, `rsync` without `-t`, or an editor), so it asks:

```text
The PostgreSQL database could not be prepared: Gateway record files under /var/lib/threatlint-web changed after they were imported into the database, while their database copies did not: identities.json, management/organizations/<sha256>/access.json. ... Only if the gateway ran from them, import them again: write 3f9c0a6e21b4d87c5e10 into /var/lib/threatlint-web/documents-reimport and start the gateway again. ...
```

If the gateway really ran from these files since the import, confirm with the code from your message:

```sh
echo 3f9c0a6e21b4d87c5e10 | sudo -u threatlint-web tee /var/lib/threatlint-web/documents-reimport
sudo systemctl start threatlint-web
```

The next start imports every such file again in one transaction, logs `Imported again from their files, as confirmed in ...` with their names and deletes `documents-reimport`. The code describes the database as it was when the start was refused (each record's version and each import), so it stays valid while the gateway keeps running from files (for example after the update script rolled back) and confirms nothing once the database changed. A `documents-reimport` file restored later with a backup is therefore ignored, and the gateway logs that it was. If the records were restored from a backup instead, do not write the code: keep the database copies as below.

For a record that you do not confirm, keep one copy, then start the gateway again:

- To keep the database copy, rename the file, for example `sudo mv /var/lib/threatlint-web/identities.json /var/lib/threatlint-web/identities.json.superseded`. Changes made while the gateway ran from files are then lost.
- To keep the file, delete the database copy, and the next start imports the file. Changes made in the database since the import are then lost:

```sh
sudo -u postgres psql --no-psqlrc threatlint -c "DELETE FROM threatlint.documents WHERE name = 'identities.json'"
```

A record that the gateway created in the database and that has no import record (a company first joined while the database was used) is refused in the same way when a file of the same name appears later than the record was last saved.

To avoid this, do not run the gateway from files once the database holds its records, and do not edit or copy the record files by hand. If a rollback ran from files, update the record files only through that gateway, and expect to confirm them at the next database start.

## Back up and restore

Back up the database and the state directory together. The database holds the shared reports and the gateway records; the state directory holds the encryption keys that the integration settings in the database need. One without the other cannot be fully restored. If you restore only the state directory from an older backup (for example to recover a key file), the gateway refuses to start when a record file differs from the one it imported, whether or not the copy kept its file times (see [Files changed after the import](#files-changed-after-the-import)); keep the database copies by renaming the named files, and do not write the code it offers.

Back up (the gateway can keep running; `pg_dump` takes a consistent snapshot):

```sh
sudo install -d -o postgres -g postgres -m 0700 /var/backups/threatlint
sudo -u postgres pg_dump --format=custom --file=/var/backups/threatlint/threatlint-$(date +%F).dump threatlint
sudo tar -C /var/lib -czf /var/backups/threatlint/threatlint-web-state-$(date +%F).tar.gz threatlint-web
```

The dump contains every company's findings and reports and its integration settings (encrypted). Keep backups only where the service account's data may go, with mode 0600, and encrypt them before they leave the host.

Restore into a provisioned database while the gateway is stopped:

```sh
sudo systemctl stop threatlint-web
sudo -u postgres psql --no-psqlrc --set ON_ERROR_STOP=1 --file /opt/threatlint/current/deploy/postgres/provision.sql
sudo -u postgres pg_restore --clean --if-exists --exit-on-error --dbname=threatlint /var/backups/threatlint/threatlint-<date>.dump
sudo tar -C /var/lib -xzf /var/backups/threatlint/threatlint-web-state-<date>.tar.gz
sudo systemctl start threatlint-web
curl --fail --header 'Host: app.threatlint.dev' http://127.0.0.1:3000/healthz
```

Run `pg_restore` as the superuser without `--no-owner`, so the restored schema and tables keep the `threatlint` role as owner. A newer gateway migrates a restored older database at startup. Migrations only add tables, columns and indexes, so an older release with PostgreSQL support also runs against a newer database: rolling the application back (as `scripts/update-app-server.sh` does after a failed health check) needs no schema change. A release from before found counts does not count, though: until the newer one runs again, reports it publishes or deletes leave **Times found** as it was. Its findings then say **Not counted** until their report is published again. A rollback to a release without PostgreSQL support runs from the files instead; see [Files changed after the import](#files-changed-after-the-import) for what that means for the gateway records.

## Rotate the password

```sh
sudo -u postgres psql --no-psqlrc -c '\password threatlint'
sudoedit /etc/threatlint-web/web.env
sudo systemctl restart threatlint-web
```

Existing connections keep working until the restart; new ones use the new password.
