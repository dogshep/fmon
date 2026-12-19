# fmon

**Fleet Monitor**: one place to see every firewall in your fleet, whatever the vendor, and which ones are affected by known CVEs. Built for MSPs, usable by any organization.

> Early development: the foundation is built (sign-in with a second factor, clients and roles,
> write-only encrypted credentials, audit log). It does not talk to any firewall yet. See the
> [vision](docs/vision.md) and [roadmap](docs/roadmap.md).

## Install

FMON runs on a Linux server with Docker Compose. Follow [docs/install.md](docs/install.md), which
also covers upgrades, backups and recovery.

## Run the tests

With Docker, after `.env` and `secrets/fmon.key` exist (the key file may be empty):

```sh
docker compose -f compose.yaml -f compose.test.yaml run --rm --build test
```

To work on the code without Docker, see [CONTRIBUTING.md](CONTRIBUTING.md#local-setup).

fmon is built spec-first with [GitHub Spec Kit](https://github.com/github/spec-kit). See [CONTRIBUTING.md](CONTRIBUTING.md) for how that works.

## License

[GPL-3.0-or-later](LICENSE)
