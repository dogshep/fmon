-- Creates the two database roles and the database. Run as a PostgreSQL superuser:
--
--   psql -v owner_password=... -v app_password=... -f db/create_roles.sql postgres
--
-- Add -v for_tests=1 to let fmon_owner create the test database. Never on a real install.
--
-- fmon_owner owns the database and every table, and runs migrations.
-- fmon_app is what the application connects as. It owns nothing and cannot bypass
-- row-level security.
\set ON_ERROR_STOP on

SELECT 'CREATE ROLE fmon_owner' WHERE NOT EXISTS (
    SELECT FROM pg_roles WHERE rolname = 'fmon_owner') \gexec
SELECT 'CREATE ROLE fmon_app' WHERE NOT EXISTS (
    SELECT FROM pg_roles WHERE rolname = 'fmon_app') \gexec

ALTER ROLE fmon_owner LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS
    PASSWORD :'owner_password';
ALTER ROLE fmon_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS
    PASSWORD :'app_password';

\if :{?for_tests}
ALTER ROLE fmon_owner CREATEDB;
\endif

SELECT 'CREATE DATABASE fmon OWNER fmon_owner' WHERE NOT EXISTS (
    SELECT FROM pg_database WHERE datname = 'fmon') \gexec

\connect fmon
GRANT USAGE ON SCHEMA public TO fmon_app;
ALTER DEFAULT PRIVILEGES FOR ROLE fmon_owner IN SCHEMA public
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO fmon_app;
