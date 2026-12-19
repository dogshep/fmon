#!/bin/sh
# Run once by the postgres image, when its data volume is first created.
set -e
export PGPASSWORD="$POSTGRES_PASSWORD"
psql -U "${POSTGRES_USER:-postgres}" -d postgres \
    -v owner_password="$FMON_DB_OWNER_PASSWORD" \
    -v app_password="$FMON_DB_APP_PASSWORD" \
    ${FMON_FOR_TESTS:+-v for_tests=1} \
    -f /fmon/create_roles.sql
