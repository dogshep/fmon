# Roadmap

1. Foundation: clients, users, roles, encrypted credential storage, audit log (built and verified, including the Docker installation and the timed quickstart)
2. CVE matching and fleet dashboard, with a manual and spreadsheet device list (built; the live quickstart run on a connected host is left; spec: `specs/002-cve-matching`)
3. FortiManager connector and fleet inventory (fills the same device list)
4. Direct FortiGate connector and configuration backups
5. Panorama connector
6. On-site collector
7. Later: patch scheduling and approvals, ticketing, email reports, SSO, guided web setup (first steps, including the first administrator; locked by a one-time code from the server)

The first release is 1 to 5, read-only.

## Future ideas

- News ticker: RSS feeds from the firewall vendors and for CVEs
- Fortinet versions, mostly for the FortiManager connector: read build numbers and the
  `7.4.10-b2867` form; decode FortiManager's split version fields (major, minor, patch where -1
  means none, build)
- Fortinet special builds: recognise a special-branch build of the same x.y.z (fewer models get
  it) instead of calling the version unknown
- Fortinet fix lines: read "Upgrade to upcoming 7.6.10 or above" (fix announced, not out yet) and
  "Migrate to a fixed release" (no fix on that branch) and show them on the advisory and match
- Models from serial numbers: when a device record has no model, take it from the serial prefix
  (`FGT60F...` gives 60F)
- Support dates: show each branch's end of engineering support and end of support, and warn
  before a branch runs out
- Advisory source keys from the vendor registry instead of a database check, so a new vendor
  needs no migration (feature 2 constitution review, open item 1)
