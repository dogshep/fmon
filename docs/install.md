# Install FMON

You need a Linux server with Docker Engine and the Compose plugin, ports 80 and 443 free, and a
host name that points to it. The host name decides which certificate FMON uses (see [Certificates](#certificates)).

## 1. Get the code and configure it

```sh
git clone https://github.com/dogshep/fmon.git && cd fmon
cp .env.example .env && chmod 600 .env
```

In `.env`, set `FMON_HOST`, and give each of these its own long random value (run
`openssl rand -hex 32` once for each):

- `FMON_SECRET_KEY`
- `FMON_DB_SUPERUSER_PASSWORD`, `FMON_DB_OWNER_PASSWORD`, `FMON_DB_APP_PASSWORD`

Leave the `DATABASE_URL` lines alone: they are for development, and Compose ignores them.
The database passwords are used when the database is first created. Changing them in `.env`
later does not change them in the database.

## 2. Create the encryption key

```sh
docker compose build
mkdir -p secrets && touch secrets/fmon.key
docker compose run --rm --no-deps -T app fmon generate-key > secrets/fmon.key
sudo chown 10001 secrets/fmon.key && sudo chmod 400 secrets/fmon.key
```

The key encrypts stored secrets. **Copy it somewhere safe, away from your database backups.**
Without it the secrets cannot be recovered, and FMON refuses to start.

## 3. Start

```sh
docker compose up -d --wait
```

## 4. Create the first administrator

```sh
docker compose run --rm app fmon create-admin
```

It asks for your email, name, the name of your first client and a password of at least 12
characters. It works once.

## 5. Sign in

Open `https://<your host name>`, sign in, and set up the second factor with an authenticator app.
Store the recovery codes it shows.

## If you cannot sign in

| Problem | Command |
|---|---|
| Blocked after 5 failures | `docker compose run --rm app fmon unlock <email>` |
| Forgotten password | `docker compose run --rm app fmon reset-password <email>` |
| Lost authenticator and recovery codes | `docker compose run --rm app fmon reset-mfa <email>` |

Another administrator can set a temporary password or reset a second factor from **Users**; these
commands are for when nobody can sign in. All are recorded in the audit log. `reset-mfa` removes
the second factor and ends the user's sessions; they set up a new one at the next sign-in.

## Certificates

- **Public host name** (such as `fmon.example.com`): the name must resolve to the server, and ports
  80 and 443 must be reachable from the internet. Caddy gets a public certificate and renews it
  itself.
- **Private host name** (such as `fmon.internal`), `localhost` or an IP address: Caddy issues a
  certificate from its own authority. Browsers warn until you trust that authority. Copy its root
  certificate off the server and add it to the trusted roots of each computer that uses FMON:

  ```sh
  docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt fmon-root.crt
  ```

After changing `FMON_HOST`, run `docker compose up -d --wait`.

## Back up

Back up the database and the key **to different places**. A database backup holds no readable
secrets without the key, and the key is useless without the database. Keep `.env` somewhere safe
too: it holds the passwords.

Database (run it on a schedule, and copy the files off the server):

```sh
umask 077
docker compose exec -T db sh -c 'PGPASSWORD="$POSTGRES_PASSWORD" pg_dump -U postgres -Fc fmon' > fmon-$(date +%F).dump
```

Key (copy it after installing, and after every replacement):

```sh
sudo cat secrets/fmon.key
```

The database backup includes the audit log.

### Restore

On a new server, do step 1 of the install, then instead of creating a key, put the saved key in
`secrets/fmon.key` with the owner and mode from step 2. To restore over an existing installation,
start here.

```sh
docker compose build
docker compose stop app caddy
docker compose up -d --wait db
docker compose exec -T db sh -c 'PGPASSWORD="$POSTGRES_PASSWORD" pg_restore -U postgres -d fmon --clean --if-exists --exit-on-error' < fmon-2026-01-31.dump
docker compose up -d --wait
```

## Upgrade

Back up the database first. Then:

```sh
git pull
docker compose build --pull
docker compose pull db caddy
docker compose up -d --wait
```

Database changes are applied before the new version starts. Read `CHANGELOG.md` for anything else
a release needs. To go back, check out the previous version and restore the backup.

## Replace the encryption key

Replace the key if it may have been seen. The key file can hold several keys, one per line: the
first encrypts and all of them decrypt.

1. Back up the database and the old key.
2. Put a new key first, keeping the old one below it. Copying into the existing file keeps its
   owner and mode.

   ```sh
   umask 077
   docker compose run --rm --no-deps -T app fmon generate-key > new.key
   sudo cat secrets/fmon.key >> new.key
   sudo cp new.key secrets/fmon.key && rm new.key
   ```

3. Re-encrypt everything and restart:

   ```sh
   docker compose run --rm app fmon rotate-key
   docker compose restart app
   ```

4. Only if `rotate-key` succeeded, remove the old key and restart:

   ```sh
   sudo sed -i '2,$d' secrets/fmon.key
   docker compose restart app
   ```

5. Save a copy of the new key. Keep the old one for as long as you keep database backups made
   with it.
