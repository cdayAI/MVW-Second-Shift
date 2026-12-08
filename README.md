# Second Shift

Governance for AI agents that run on other platforms, an agent factory, and
work discovery (Ekko).

[Workflow backlog and verification](docs/backlog.md)

## Status

Early. What works today:

- **Outside-agent governance.** Enroll an agent that runs on another platform,
  issue its access key, screen an action before it happens, record its runs
  and spend, cap its budget, contain it after repeated refusals, and suspend
  or release it. Operators use the **Outside agents** and **Agent controls**
  pages; agents call the API under `/api/v1/external/`, described by the
  connection file at `/api/v1/external/openapi.json`.
- **Approvals.** A risky action an agent asks about waits on the **Approvals**
  page until a person approves or rejects it. A high-risk approval needs an
  acknowledgement, and the decision is bound to the exact request the person
  saw. The person is shown the agent's own description of the action
  (shortened, secrets removed); set `[external_agents] show_request_detail =
  false` to keep requests content-free.
- **Drift.** Each enrolled agent's activity is recorded as daily totals. An
  administrator approves a baseline; after that a new tool, a shifted tool
  mix, changed volume or cost, more refusals or failures, a changed model,
  version or configuration, or an agent that stops reporting is shown on the
  agent's page, written to the audit log and alerted once. Set
  `[agent_drift] on_drift = "contain"` to also block an agent on a
  high-severity change. A run report may carry the names of the tools used
  (`tools`) and the agent's own version, configuration digest and model
  (`declared`).
- **Platform checks.** Second Shift can ask Microsoft Entra Agent ID,
  Microsoft Foundry, Copilot Studio, ServiceNow and Workday which agents exist
  and how each is set up, so a change is noticed even when the agent reports
  nothing and agents nobody enrolled are listed. Read-only. Each check was
  written from the vendor's documentation; the parts that documentation does
  not settle are listed in [docs/platform-checks.md](docs/platform-checks.md).
- **Alerts.** To a Microsoft Teams channel and by email, with a test call for
  administrators. See [docs/alerts.md](docs/alerts.md).
- **Sign-in and roles.** OpenID Connect (for example Microsoft Entra ID), or a
  single break-glass token. With neither configured the app only answers on
  the local machine. A person's role can come from the app roles in their
  sign-in token. Besides administrator, operator, auditor and viewer there
  are a governance lead, an approver (decides waiting requests and nothing
  else) and a responder (pauses, resumes and limits agents, and uses the
  emergency stop). See [docs/sign-in-roles.md](docs/sign-in-roles.md).
- **Emergency stop.** While it is on, an outside agent is told no before it
  acts, told to stop at its next heartbeat, and cannot start live work.
- **Dashboard Copilot.** Find an enrolled agent or waiting approval by its
  exact ID and open the matching scorecard, connection guide or approval
  card. Administrators can find an exact platform discovery and open its
  enrollment review. Responders with access to Agent controls can review and
  confirm a pause or resume through the same controls used on that page.
  Approvers can also review, approve or
  reject an outside agent's screened action, see votes toward quorum, and
  check an interrupted decision.
- **Agent factory.** Draft, test, review and release agents when the Second
  Shift runtime is installed. [Agent factory guide](docs/agent-factory.md)
- **Ekko work discovery.** The desktop recorder and Ekko page support
  consent, enrollment, activity hand-over, suggestions, private plans and
  erasure. Off until `[ekko] enable` is set. [Ekko guide](docs/ekko.md)

Proven against a live PostgreSQL 16 server: the Postgres tests, the whole suite
with the database connected, and the app itself (start, enroll, run report,
parked request, approval). Not yet proven outside this repository's tests:
nothing has been run against a live Microsoft tenant, ServiceNow instance or
Workday tenant, a real Teams channel or a real mail server.

With PostgreSQL as the database, the app's own records (enrolled agents, the
trust registry, signed-request replay checks, revocations, drift, platform
checks, Copilot Studio gate tickets, Teams cards and links, reminders, owner
notes, alert deliveries, ServiceNow incidents, sign-in roles and signed-out
sessions) are rows in the `second_shift_records` table. Browser sessions and
Ekko stores also use PostgreSQL when it is configured. Keep one app replica
and persist its data folder for file-backed records such as Settings and the
signed audit log. [Azure deployment guide](docs/deploy-azure.md)

## Run

Python 3.11 or 3.12.

```bash
python3.12 -m venv .venv
```

```bash
.venv/bin/pip install -e './runtime[office]' -e '.[postgres,dev]'
```

```bash
MAVERICK_EXTERNAL_AGENTS=1 MAVERICK_CONTROL_PLANE=1 .venv/bin/python -m maverick_dashboard.app
```

Then open http://127.0.0.1:8765/. Run one app replica per data folder (up to 4
coordinated dashboard worker processes inside that replica via
`SECOND_SHIFT_DASHBOARD_WORKERS`): audit logs are hash-chained and assume a
single coordinator per data folder.

## Security & Operations

- [Security Policy](SECURITY.md)
- [Key & Secret Rotation Runbook](docs/runbooks/key-rotation.md)
- [Backup & Disaster Recovery Runbook](docs/runbooks/disaster-recovery.md)
- [Incident Response Runbook](docs/runbooks/incident-response.md)
- [Data Retention & Privacy Runbook](docs/runbooks/data-retention-and-privacy.md)

## Test

```bash
.venv/bin/python -m pytest -q -n auto --dist loadfile
```

The same command with `MAVERICK_TEST_SECURE_DEFAULT=1` runs the suite in the
production security posture. With `MAVERICK_PG_DSN` set to a PostgreSQL login
that may create databases (and roles, for the isolation test), the Postgres
tests run too; each uses a database it creates and removes.

```bash
.venv/bin/python -m ruff check .
```

## Database

SQLite in the data folder by default. For PostgreSQL set
`MAVERICK_WORLD_BACKEND=postgres` and `MAVERICK_PG_DSN`; the schema is created
and migrated at start, and the app's records move into the same database (see
above). `MAVERICK_PG_RLS=1` adds database-level isolation, and
`MAVERICK_PG_POOL_SIZE` keeps that many connections open for reuse.

## Settings

Settings are read from `~/.maverick/config.toml`; environment variables use the
`MAVERICK_` prefix (`SECOND_SHIFT_` is accepted as an alias). Sign-in with an
identity provider is configured in the `[auth.oidc]` section.
