# FMON (Fleet Monitor): vision

Agreed. See [roadmap](roadmap.md).

## Problem
Firewall CVEs keep arriving across vendors (Palo Alto, Fortinet, Cisco, SonicWall and others). Larger companies and MSPs run hundreds or thousands of mixed firewalls. Finding out what is affected means checking documentation and logging into devices one client or division at a time. It takes hundreds of hours, misses undocumented replacements, and delays patching. Existing tools tend to be expensive or take heavy setup and upkeep.

## Users
Network engineers and administrators, technical but short on time or budget. Built for MSPs first, and usable by a single organization.

## Goal
A vendor-agnostic single pane of glass for the whole firewall fleet, as simple as possible.

## Day one
- Collect, standardize and summarize: make, model, firmware, status and configuration backups
- Show which firewalls are affected by which CVEs, from vendor security advisories (PSIRT) and other CVE sources
- First connectors: FortiManager, direct FortiGate, then Panorama. Others (UniFi, Cisco, SonicWall and more) follow
- Clients and divisions have separate data and user access

## Later (target: six months)
- Scheduled patching, in bulk or one-off
- Full audit trail and change control
- Ticketing (ServiceNow, ConnectWise) and email reports

## Boundaries
- The only writes to a device are patches. No other configuration changes, ever.
- No fully automatic patching for now: a person sets the schedule.

## Constraints
- Web front end on a server, with a database
- Some client sites are not reachable from the server and need a small on-site collector
- Configuration backups, credentials and API keys are encrypted, including in single-user setups
- SSO with role-based access as needed
- Language and stack are open; expected to keep growing
