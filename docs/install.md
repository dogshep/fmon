# Install FMON

You need a Linux server with Docker Engine and the Compose plugin, ports 80 and 443 free, and a
host name that points to it. A public host name gets a public certificate. `localhost`, an IP
address or a private name such as `fmon.internal` gets one from Caddy's own authority, which
browsers warn about until you trust it.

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
