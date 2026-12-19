#!/bin/sh
# `web` starts the server, after checking the key. Anything else is run as given.
set -e
if [ "$1" = "web" ]; then
    fmon check-key
    exec gunicorn fmon.wsgi:application --bind unix:/run/fmon/app.sock --workers 3
fi
exec "$@"
