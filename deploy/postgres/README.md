# PostgreSQL for the web gateway

With `THREATLINT_DATABASE_URL` set, the hosted gateway keeps its state in PostgreSQL:

- the shared report library: the findings and reports of every member of a company, which all members of that company can browse;
- the gateway's own records: identities, organizations, company access and integration settings.

Without it, the gateway keeps the same data in files under `THREATLINT_WEB_STATE_DIR`, as before. That suits one gateway on one host. The desktop Workbench never uses PostgreSQL.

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

Percent-encode `@ : / ? # %` in the password. For a managed server on another host, add `?sslmode=verify-full` and install its CA certificate, so the connection is encrypted and the server is verified.

Start the gateway after PostgreSQL. Create a systemd drop-in with `sudo systemctl edit threatlint-web`:

```ini
[Unit]
Wants=postgresql.service
After=postgresql.service
```

Then `sudo systemctl restart threatlint-web`.

At startup the gateway:

1. Connects and applies any missing schema migrations, each in its own transaction, holding a PostgreSQL advisory lock so two gateways never migrate at once. Migrations only add tables, columns and indexes. Applied migrations are listed in the `schema_migrations` table.
2. Imports the gateway records it already has on disk (identities, organizations, company access and integration settings) once, into the `documents` table. A record already in the database is never overwritten by a file. The files stay on disk untouched; keep them until you have checked the migration and taken a database backup.
3. Starts serving.

If the database cannot be reached or a migration fails, the gateway prints the reason (never the URL or password) and exits with status 1, before taking any state lock; systemd retries it. Encryption key files (such as `integration-management.key` under each company's management folder) and the gateway lock always stay in `THREATLINT_WEB_STATE_DIR`.

`GET /healthz` reports the database:

```json
{ "status": "ok", "database": "ok", "documents": "ok" }
```

It answers 503 with `"status": "degraded"` when the database does not answer within two seconds (`"database": "unavailable"`) or a gateway record is waiting to be saved again after a failed write (`"documents": "retrying"`). `scripts/update-app-server.sh` treats a 503 as a failed update and rolls back, so check the database before updating.

## Back up and restore

Back up the database and the state directory together. The database holds the shared reports and the gateway records; the state directory holds the encryption keys that the integration settings in the database need. One without the other cannot be fully restored.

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

Run `pg_restore` as the superuser without `--no-owner`, so the restored schema and tables keep the `threatlint` role as owner. A newer gateway migrates a restored older database at startup. Migrations only add tables, columns and indexes, so an older release also runs against a newer database: rolling back the application (as `scripts/update-app-server.sh` does after a failed health check) needs no database change.

## Rotate the password

```sh
sudo -u postgres psql --no-psqlrc -c '\password threatlint'
sudoedit /etc/threatlint-web/web.env
sudo systemctl restart threatlint-web
```

Existing connections keep working until the restart; new ones use the new password.
