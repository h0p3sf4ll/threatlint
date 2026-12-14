-- Provisions the PostgreSQL role, database and schema for the Threatlint web gateway.
--
-- Run it once as the PostgreSQL superuser, with psql 10 or later, then set the role's password with
-- \password (deploy/postgres/README.md):
--
--   sudo -u postgres psql --no-psqlrc --set ON_ERROR_STOP=1 --file deploy/postgres/provision.sql
--
-- It can be run again: it creates only what is missing and reapplies the grants.
--
-- The role is the least the gateway needs: it can log in, connect to its own database and owns one
-- schema, where the gateway's startup migrations create and alter its tables. It is not a superuser,
-- cannot create databases or roles, cannot bypass row security and has no replication rights. No
-- password is set here, so none is ever written to a file, the shell history or the server log.

\set ON_ERROR_STOP on

SELECT NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'threatlint') AS create_role \gset
\if :create_role
CREATE ROLE threatlint LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS
  CONNECTION LIMIT 24;
\endif
-- The gateway holds at most 11 connections: its pool of 10, one of them the session that holds the
-- gateway's one-gateway-per-database lock, and one that checks that lock. 24 leaves room for a
-- restarting gateway's attempts to connect while the server still holds its previous run's sessions.
ALTER ROLE threatlint LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS
  CONNECTION LIMIT 24;

SELECT NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'threatlint') AS create_database \gset
\if :create_database
CREATE DATABASE threatlint ENCODING 'UTF8' TEMPLATE template0;
\endif

-- Only the gateway role may connect; it may not create schemas in the database.
REVOKE ALL ON DATABASE threatlint FROM PUBLIC;
GRANT CONNECT, TEMPORARY ON DATABASE threatlint TO threatlint;

\connect threatlint

-- Nothing in the public schema: every gateway table lives in the role's own schema.
REVOKE ALL ON SCHEMA public FROM PUBLIC;
CREATE SCHEMA IF NOT EXISTS threatlint AUTHORIZATION threatlint;
ALTER SCHEMA threatlint OWNER TO threatlint;
REVOKE ALL ON SCHEMA threatlint FROM PUBLIC;
ALTER ROLE threatlint IN DATABASE threatlint SET search_path = threatlint;
