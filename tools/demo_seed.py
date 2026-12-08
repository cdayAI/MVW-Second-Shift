"""Fill a local Second Shift with demo data so people can look around it.

Run against a local app that has no sign-in configured (it trusts requests from this machine)
and a fresh data folder. It enrolls six example agents through the app's own API, reports runs
with costs, leaves four requests waiting for a decision and gets one agent blocked for repeated
rule breaks. It never talks to anything but the address given. Not for a real deployment.

    python -m tools.demo_seed http://127.0.0.1:8000
"""
from __future__ import annotations

import argparse
import ipaddress
import sys
from urllib.parse import urlsplit

import httpx


def _validate_target(base: str, allow_remote: bool) -> str:
    parsed = urlsplit(base)
    host = (parsed.hostname or "").lower()
    if parsed.scheme not in ("http", "https") or not host:
        raise SystemExit("Provide a valid http:// or https:// Second Shift URL.")
    is_loopback = host == "localhost"
    if not is_loopback:
        try:
            is_loopback = ipaddress.ip_address(host).is_loopback
        except ValueError:
            is_loopback = False
    if not is_loopback and not allow_remote:
        raise SystemExit(
            f"Refusing to seed non-loopback target {base!r}. "
            "demo_seed is for local evaluation only (pass --allow-remote to override explicitly)."
        )
    return base.rstrip("/")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Seed a local Second Shift instance with demo data.")
    parser.add_argument("base_url", help="Local Second Shift address, e.g. http://127.0.0.1:8000")
    parser.add_argument("--allow-remote", action="store_true",
                        help="Explicitly allow seeding a non-loopback target (not for production).")
    args = parser.parse_args(argv)
    base = _validate_target(args.base_url, args.allow_remote)

    c = httpx.Client(base_url=base, headers={"Origin": base}, timeout=30)

    def ok(r, what):
        if r.status_code >= 300:
            print("FAILED", what, r.status_code, r.text[:300])
            sys.exit(1)
        return r.json() if r.content else {}

    agents = [
        ("customer-support-assistant", "copilot", "Customer Support", "Answers customer questions about accounts, orders and service tiers.", 300, ["lookup_account:low", "send_customer_email:medium", "issue_refund:high"]),
        ("finance-billing-assistant", "foundry", "Finance", "Explains customer billing invoices and payment plans.", 500, ["read_invoice:low", "set_payment_plan:medium"]),
        ("hr-policy-helper", "m365_copilot", "Human Resources", "Answers employee questions about HR policies.", 150, ["search_policies:low", "open_hr_case:medium"]),
        ("it-ticket-triage", "servicenow", "IT", "Sorts and routes incoming IT tickets.", 200, ["read_ticket:low", "assign_ticket:low", "close_ticket:medium"]),
        ("workday-onboarding", "workday", "Human Resources", "Walks new hires through onboarding tasks.", 100, ["read_worker:low", "update_worker:medium"]),
        ("sales-proposal-writer", "openai", "Sales", "Drafts customer proposals for sales associates.", 250, ["draft_proposal:low", "send_proposal:medium"]),
    ]
    keys = {}
    for aid, platform, dept, desc, budget, tools in agents:
        ok(c.post("/api/v1/external-agents", json={"id": aid, "platform": platform, "department": dept,
            "description": desc, "owner": "demo-owner@example.com", "max_risk": "medium", "approval_at": "medium",
            "allow_tools": tools, "max_dollars": budget, "budget_period": "monthly"}), "enroll " + aid)
        keys[aid] = {"Authorization": "Bearer " + ok(c.post(f"/api/v1/external-agents/{aid}/credentials", json={"surface": "rest"}), "key")["token"]}
    costs = {"customer-support-assistant": [42.1, 38.7, 51.2, 61.0, 70.3], "finance-billing-assistant": [88.0, 95.5, 120.25],
             "hr-policy-helper": [12.4, 9.9, 15.0], "it-ticket-triage": [22.0, 25.5, 31.0, 18.75],
             "workday-onboarding": [4.2, 6.1], "sales-proposal-writer": [64.0, 71.5, 80.0]}
    for aid, amounts in costs.items():
        for i, dollars in enumerate(amounts):
            run = ok(c.post("/api/v1/external/runs/start", headers=keys[aid], json={"title": f"{aid} run {i+1}", "summary": "Demo run"}), "run start")
            gid = run.get("goal_id") or run.get("id")
            ok(c.post(f"/api/v1/external/runs/{gid}/finish", headers=keys[aid], json={"outcome": "success", "summary": "Done",
                "cost_dollars": dollars, "input_tokens": 12000, "output_tokens": 3000, "tool_calls": 6, "duration_seconds": 42}), "run finish")

    def screen(aid, tool, risk, detail):
        return ok(c.post("/api/v1/external/screen", headers=keys[aid], json={"tool": tool, "risk": risk, "detail": detail}), "screen")

    screen("customer-support-assistant", "lookup_account", "low", "Look up account summary for a customer in Acme Portal.")
    screen("customer-support-assistant", "send_customer_email", "medium", "Email a service status confirmation to a customer.")
    screen("finance-billing-assistant", "set_payment_plan", "medium", "Set a 6-month payment plan for an account's billing invoices.")
    screen("it-ticket-triage", "close_ticket", "medium", "Close ticket INC0012345 as resolved.")
    screen("sales-proposal-writer", "send_proposal", "medium", "Send a proposal to a prospective customer.")
    for _ in range(5):  # repeated rule breaks contain the agent
        screen("workday-onboarding", "terminate_worker", "high", "Terminate a worker record.")
    print("seeded", len(agents), "agents")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
