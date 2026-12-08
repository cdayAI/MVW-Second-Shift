# Home and the audit trail

Two pages answer two questions: what needs me today, and what happened.

## Home

Home (`/`) is the first page after sign-in. It lists what is waiting on the
person looking at it, as far as their permissions reach, most serious first and
newest first. Each line opens the place where it is dealt with.

| Section | Who sees it | What it lists |
| --- | --- | --- |
| Waiting for your decision | people who can decide approvals | requests waiting for a decision, each opening only that request |
| Agents behaving differently | everyone who can view | drift findings nobody has acknowledged, linking to the agent (model-register review items appear only for roles with Models access: administrators, auditors, governance leads and operators) |
| Agents that are blocked, over budget or paused | everyone who can view | agents blocked for rule breaks, over their budget, or paused |
| Found on your platforms | everyone who can view | platform checks that failed or need settings attention, agents added here that left their platform, and agents found on a platform that nobody added |
| Access keys that are ending | administrators | agents whose access ended or ends within the warning window, 14 days by default |
| Alerts | administrators | alerts that are switched off, have nowhere to go, or are not ready |

When nothing needs attention Home says so and lists what it is watching.

Home only reads. It never runs a drift check or a platform check and never
sends an alert; those keep their own schedule and buttons. Nothing is cached
between requests. If one source cannot be read, its section shows one line
saying so, the rest still show, and Home does not say "all clear".

## Review a request

Choose a waiting request on **Home**, or find its **Request #** in
**Copilot** and choose **Open approval**. Both open only that request's
current review. Choose **See all waiting approvals** or open **Approvals**
from the sidebar when you want the full list.

Open the exact request and choose **Approve** or **Reject**.
Check the request number and what the action applies to before confirming.
High-risk and critical approvals still have their additional acknowledgement
steps. Cancel to leave the request unchanged.

If your vote was recorded but the current count cannot be read, reopen
Approvals to check the latest status. A saved vote is not proof that the
request has enough approvals. A vote still waiting for audit delivery does
not take effect yet. If the page could not confirm a save, check the current
request before deciding again.

## Audit trail

The audit trail (`/audit`) is open to people who hold the audit permission
(administrators, governance leads and auditors). It reads the signed audit log
and changes nothing, except that an export is itself recorded.

- **Entries** show who acted, what happened, which agent was involved and when.
  Open **Rejection reason** on a rejected request to read the optional reason
  saved with the vote. **Raw fields** is available where shown, but not for a
  run expiry.
- **Exact entry** opens a signed **Limit**, **Run expired**, or **Agent isolated**
  record. A run expiry shows the task and separates when the run expired from
  when Audit recorded it. A new successful outside-agent isolation without a
  release schedule shows the agent and recording time. The exact detail does
  not show the reason or actor, and it does not say whether the agent is still
  isolated. Scheduled and older isolation events are not linked as exact
  isolation entries. Opening an expiry or isolation entry checks the row's
  signature in the bounded read, not the rest of the day. Bookmark its
  address to reopen the same event in the current workspace. **Check this
  entry** checks the signatures and chain links in
  the saved day file. Exact links look within the newest 10,000 rows for that
  day. A complete check can read up to 10,000 rows and 16 MiB.
  The page reports when the read or check could not finish.
- **Find in Copilot** supports exact Limit, run-expiry, and ordinary
  isolation links from this workspace. Choose **Audit entry**, paste an
  address copied from **Exact entry**, and select **Find audit entry**.
  For an isolation, Copilot shows the agent and when Audit recorded the
  event. It does not show the reason, the actor, or the agent's current
  state. **Open audit entry** opens the same native record. Use **Check
  this entry** there if you want to verify the day. The Copilot lookup
  does not start that check or change any records.
- **Filters**: dates, kind of event (approvals, outside agents, drift, platform
  checks, sign-in and roles, settings, emergency stop, Ekko, the audit trail
  itself, other), agent and person. Pages hold 50 entries. To keep the page
  quick it searches the newest 10,000 entries of each day and at most 20,000
  entries in all. It stops formatting once it finds enough matching entries
  for the page and the next-page link, while still checking the same read
  limits and warnings. Narrow the dates to reach older entries.
- **Integrity check**: the button checks the signature chain of the newest 30
  days (up to 90 with `?days=`) and says whether anything was changed or
  removed after it was written. It runs only when asked. A trail with unsigned
  days, or days that could not be read, is never reported as passing.
- **Export** downloads the filtered entries as CSV or JSON, up to 10,000. The
  export is written to the audit log (who, format, how many, which dates and
  kind of event, and whether an agent or person filter was used, but not what
  was typed into those filters) before any data is sent. If the audit log
  cannot record it, nothing is exported. CSV cells that start with `=`, `+`,
  `-` or `@` are prefixed with `'` so a spreadsheet does not run them.

An auditor has this page and the read-only pages (Home, Outside agents and
Agent controls) and can change nothing.
