# Feature Specification: Foundation

**Feature Branch**: `001-foundation`

**Created**: 2026-12-19

**Status**: Draft

**Input**: User description: "Foundation: clients, users, roles, encrypted credential storage, audit log"

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Set up and sign in (Priority: P1)

An administrator installs FMON, creates the first account and signs in securely.

**Why this priority**: Nothing else can be used or protected without it.

**Independent Test**: Install on a clean server, create the first administrator, sign out and back in.

**Acceptance Scenarios**:

1. **Given** a new installation, **When** the installer creates the first administrator, **Then** that person can sign in and first-time setup cannot be run again.
2. **Given** an account with no second factor, **When** its owner first signs in, **Then** they must set one up before doing anything else.
3. **Given** repeated failed sign-ins, **When** the limit is reached, **Then** further attempts are blocked for a period and recorded.

---

### User Story 2 - Separate clients and control access (Priority: P1)

An MSP administrator creates clients and gives each user a role on the clients they work with.

**Why this priority**: Separation is very hard to add after data exists.

**Independent Test**: Create two clients and a user limited to one; confirm the other is invisible to them everywhere.

**Acceptance Scenarios**:

1. **Given** a user assigned only to client A, **When** they list, search or directly request anything of client B, **Then** nothing is returned and its existence is not revealed.
2. **Given** a user with the Viewer role, **When** they attempt any change, **Then** it is refused and recorded.
3. **Given** a single organization, **When** it uses one client, **Then** no extra MSP setup is required.

---

### User Story 3 - Store device credentials safely (Priority: P2)

An engineer saves the credentials FMON will use to reach a client's firewalls or management platforms.

**Why this priority**: Needed by the first connector, and the most sensitive data held.

**Independent Test**: Save a credential, confirm it cannot be viewed again and is unreadable in stored data and logs.

**Acceptance Scenarios**:

1. **Given** a saved credential, **When** any user views it, **Then** they see its name, type and dates but never the secret.
2. **Given** a copy of the stored data without the encryption key, **When** it is inspected, **Then** no secret is readable.
3. **Given** a saved credential, **When** it is replaced or deleted, **Then** the change is recorded and the old secret can no longer be used.

---

### User Story 4 - Review the audit log (Priority: P2)

An administrator finds out who did what, and when.

**Why this priority**: Required for change control and incident review. Recording starts with story 1; this story is the ability to search and export.

**Independent Test**: Perform known actions, then find each by user, client and time, and export the results.

**Acceptance Scenarios**:

1. **Given** recorded activity, **When** an administrator filters by user, client, action or time, **Then** matching entries are shown and can be exported.
2. **Given** an administrator limited to client A, **When** they view the log, **Then** they see only client A entries.
3. **Given** any user, **When** they try to edit or delete an entry, **Then** there is no way to do so.

### Edge Cases

- The last platform administrator cannot be removed, disabled or demoted.
- A user who loses their second factor can be reset by an administrator or, for the only administrator, from the server itself.
- A user who forgets their password gets a temporary one from an administrator; the only administrator sets one from the server.
- If the encryption key is missing or wrong at start-up, FMON refuses to run and says why.
- If an audit entry cannot be written, the action is not performed.
- Removing a user's access takes effect on their current session.
- Removing a client that holds data requires confirmation and keeps its audit history.

## Requirements *(mandatory)*

### Functional Requirements

**Accounts and sign-in**

- **FR-001**: System MUST provide one-time creation of the first administrator.
- **FR-002**: Users MUST sign in with multi-factor authentication: a local account with a password and second factor, or, once supported, single sign-on that enforces it.
- **FR-003**: System MUST limit repeated failed sign-ins and end idle sessions.
- **FR-004**: Administrators MUST be able to create, disable and reset accounts.
- **FR-018**: System MUST let a forgotten password be recovered: an administrator sets a temporary password, or, for the only administrator, it is set from the server itself. A password set by someone else MUST be changed at the next sign-in, and recovery MUST NOT bypass the second factor.

**Clients and roles**

- **FR-005**: Administrators MUST be able to create, rename and archive clients.
- **FR-006**: System MUST provide these roles: Platform Administrator (everything, all clients), Client Administrator (users and settings for assigned clients), Engineer (manage credentials and devices for assigned clients) and Viewer (read only for assigned clients).
- **FR-007**: A user MUST be able to hold different roles on different clients.
- **FR-008**: System MUST deny any access not explicitly granted, on every request.

**Credentials**

- **FR-009**: Engineers and above MUST be able to add, replace and delete credentials belonging to a client.
- **FR-010**: System MUST encrypt stored secrets, keep the encryption key apart from the stored data, and never display or export a secret after it is saved.
- **FR-011**: System MUST document how to back up and replace the encryption key.

**Audit**

- **FR-012**: System MUST record every request made to it and every call it makes to outside systems, with actor, client, action, target, time and outcome, with secrets masked.
- **FR-013**: System MUST record sign-ins, refusals and every change to accounts, roles, clients and credentials.
- **FR-014**: Audit entries MUST NOT be changeable through the application and MUST be kept for at least one year by default.
- **FR-015**: Administrators MUST be able to filter and export the audit log within their client access.

**Operation**

- **FR-016**: Everything a user can do in the web interface MUST pass the same access checks and logging as any other way into FMON.
- **FR-017**: System MUST be installable and upgradable by following one short document.

### Key Entities

- **Client**: An organization or division whose data is kept separate.
- **User**: A person with an account and a second factor.
- **Role assignment**: A user's role on one client, or platform-wide.
- **Credential**: An encrypted secret, with a name and type, belonging to one client.
- **Audit entry**: A permanent record of one action or call.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: A network administrator goes from a clean server to first sign-in in under 30 minutes using only the documentation.
- **SC-002**: A new client and a user with access to it can be set up in under 2 minutes.
- **SC-003**: Tests of every way of reading or changing data find zero cases of access across clients.
- **SC-004**: No saved secret appears in stored data, logs or exports in readable form.
- **SC-005**: Every action in the acceptance scenarios can be found in the audit log.
- **SC-006**: With 100 clients and one million audit entries, a filtered audit search returns in under 3 seconds.

## Assumptions

- Single sign-on is a later feature; accounts and roles must allow adding it.
- Times are stored in UTC (GMT).
- Devices, connectors, CVE matching and the on-site collector are separate features.
- One FMON installation serves one operator (an MSP or a company). Hosting many operators is out of scope.
- Divisions of one company are represented as clients.
- English only for the first release.
