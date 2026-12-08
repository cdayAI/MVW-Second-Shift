# Work for Codex on Second Shift, round 5: bringing in an agent

Follow "Working without Claude" in `handoff/codex-round-3.md`. One pull request per job. The project
maintainer asked for this: "There needs to be an easy way for the user to bring in an agent."

## 1. A guided "Add an agent" flow

Branch `codex/add-agent-flow`. Today the Outside agents page (`templates/external_agents.html`)
shows one form with twelve fields. Agents found by platform checks can be added pre-filled
("Watched" in `docs/connect-an-agent.md`), but only when platform checks are on, and after adding,
"Connect it" opens the connection guide (`_connect_guide.html`, `connect_agent_api.py`). Replace
the long form, as the first thing a person sees, with a short guided flow on the same page
(no page reload; shared stylesheet and helpers in `static/`; keyboard and screen reader usable):

1. **Where does it run?** One tile per platform in `external_agents.PLATFORMS`, plus "Something
   else" (custom).
2. **Which agent?** If platform checks for that platform have found agents nobody added, a
   searchable list of them; picking one fills name, what it does, owner and platform record. If
   checks are off for that platform, the person types a name and what it does, and an
   administrator sees a link to turn the platform's checks on.
3. **How careful should Second Shift be?** The starter rule sets (`maverick/starter_rules.py`)
   as cards, each saying in plain words what it allows: riskiest action, what needs a person's
   approval, spending limit, when keys expire. "I will set the limits myself" opens today's
   full form with everything filled in so far.
4. **Who answers for it?** Owner (a people search from the Entra directory when it is
   configured, `maverick/entra_directory.py`; an email address otherwise) and department.
5. **Check and add.** A plain summary, then **Add agent**. On success, go straight to that
   agent's "Connect it" guide (key shown once, connection file, the steps for its platform).

Also: **Add all found agents** for an administrator, with one starter rule set for all of them,
showing the list before anything is added; and the Home page's "Outside agents" button leading to
this flow when no agent has been added yet.

Use the existing enrollment API and permission checks; add no new way to enroll. Tests first for
every step that validates or decides (prefill from a found agent, a starter set applied, bulk add
refusing without the admin permission, nothing added before the last step). Update
`docs/connect-an-agent.md`. Add to the review queue (it touches enrollment).

## 2. Setting up platform checks, one platform at a time

Branch `codex/platform-setup`. The project maintainer noted: "this needs to be easier", about the Platform checks part of
the Settings page. Today it is a long list of separate fields, each with its own Save button,
asking for the names of environment variables ("variable for the tenant id", "variable for the
client id") and pointing to the deployment's file for addresses. Replace that section with one
card per platform (Microsoft Entra Agent ID, Microsoft Foundry, Copilot Studio, ServiceNow,
Workday):

- each card shows a plain status: **Not set up**, **Missing something** (saying exactly what, in
  words: "the Foundry client secret is not in Key Vault"), or **Working, last checked 10:42, found
  14 agents**;
- **Set up** opens short numbered steps for that platform: what to create on the platform (app
  registration, permissions, integration user), with links to the platform's documentation, and
  what goes into Key Vault or the deployment's file;
- use one naming convention for the credential variables, the same names the Azure kit and
  `deploy/azure/register-entra.sh` create, and fill them in by default, so an administrator
  normally types nothing; an "Advanced" part still allows other names. Where Microsoft supports
  it, let a Microsoft platform use the app's own managed identity so no secret is needed at all;
  confirm per platform from Microsoft's documentation and cite it;
- **Test connection** on each card runs one read-only check against that platform now and shows
  the result in plain words (never a secret, a token or a raw error);
- **Turn on** per card (one switch, one Save for the card), and how often checks run as one
  choice at the top (every 15 minutes, hour, 4 hours, day).

Keep every rule the current settings follow: credentials are variable names, never values;
addresses that the server calls stay where `AGENTS.md` rule 5 requires (no caller-supplied URLs);
`admin` permission; locked settings stay locked. Tests first for the status logic and the test
button's refusals. Update `docs/platform-checks.md`. Add to the review queue.

## 3. Small fixes found while looking around

Branch `codex/small-fixes`.

- Home page: a blocked agent is named by its description instead of its name ("Walks new hires
  through onboarding tasks. is blocked for breaking rules."). Use the agent's name; the
  description may follow it. Test first.
- The agent factory's "not installed" message (`maverick/factory/__init__.py`) tells an
  administrator to run `pip install 'second-shift[factory]'`, which fails because the runtime is
  not published. Say to install it from the repository's `runtime` folder
  (`pip install './runtime[office]'`), as `pyproject.toml` and the Azure image do.
- `tests/new/test_owner_note.py::test_spend_above_eighty_percent_only` and
  `test_the_note_lists_every_kind_of_item_with_links` fail on 30 November 2026 on an unchanged
  checkout. Find out whether the test or the owner note is wrong at the end of a month (UTC versus
  the month the spend is counted in), fix the one that is wrong, and add a test pinned to a
  month's last day and first day.
