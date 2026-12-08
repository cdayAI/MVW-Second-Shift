"""Build the Second Shift Teams app package (a zip of manifest and icons).

    python teams-app/build_package.py --bot-app-id <Microsoft App ID> --hostname <host> \
        [--privacy-url https://...] [--terms-url https://...] [--out second-shift-teams.zip]

``--hostname`` is where Second Shift is reached, without ``https://`` (for
example ``secondshift.contoso.com``). The package holds no secret. Upload it in
Teams (see docs/teams-approvals.md). Standard library only.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
import zipfile
from pathlib import Path
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
GUID = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
HOST = re.compile(r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,}")


def _validate_https_url(value: str, label: str) -> str:
    parsed = urlsplit(value)
    host = (parsed.hostname or "").lower()
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = False
    if (parsed.scheme != "https" or not host or host in {"localhost", "localhost.localdomain"}
            or is_ip or parsed.username or parsed.password or parsed.fragment):
        raise SystemExit(f"The {label} must be a public https:// URL without embedded credentials.")
    return value


def render(
    bot_app_id: str,
    hostname: str,
    *,
    privacy_url: str | None = None,
    terms_url: str | None = None,
) -> str:
    if not GUID.fullmatch(bot_app_id):
        raise SystemExit("The bot app id must be the Microsoft App ID, a GUID such as 00000000-0000-0000-0000-000000000000.")
    if not HOST.fullmatch(hostname):
        raise SystemExit("Give the host name only, such as secondshift.contoso.com (no https:// and no path).")
    lower_host = hostname.lower()
    privacy = _validate_https_url(privacy_url or f"https://{lower_host}", "privacy URL")
    terms = _validate_https_url(terms_url or f"https://{lower_host}", "terms of use URL")
    text = (HERE / "manifest.template.json").read_text(encoding="utf-8")
    text = (
        text.replace("{{BOT_APP_ID}}", bot_app_id.lower())
        .replace("{{HOSTNAME}}", lower_host)
        .replace("{{PRIVACY_URL}}", privacy)
        .replace("{{TERMS_URL}}", terms)
    )
    if "{{" in text or "}}" in text:
        raise SystemExit("Rendered Teams manifest still contains unreplaced template placeholders.")
    json.loads(text)  # refuse to write a manifest that is not valid JSON
    return text


def build(
    bot_app_id: str,
    hostname: str,
    out: Path,
    *,
    privacy_url: str | None = None,
    terms_url: str | None = None,
) -> Path:
    manifest = render(bot_app_id, hostname, privacy_url=privacy_url, terms_url=terms_url)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as package:
        package.writestr("manifest.json", manifest)
        package.write(HERE / "color.png", "color.png")
        package.write(HERE / "outline.png", "outline.png")
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--bot-app-id", required=True)
    parser.add_argument("--hostname", required=True)
    parser.add_argument("--privacy-url", default=None, help="Public HTTPS privacy policy URL.")
    parser.add_argument("--terms-url", default=None, help="Public HTTPS terms of use URL.")
    parser.add_argument("--out", default="second-shift-teams.zip")
    args = parser.parse_args(argv)
    print(build(args.bot_app_id, args.hostname, Path(args.out), privacy_url=args.privacy_url, terms_url=args.terms_url))
    return 0


if __name__ == "__main__":
    sys.exit(main())
