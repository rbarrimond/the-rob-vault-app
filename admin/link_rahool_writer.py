"""Link the dedicated Bungie writer from an operator terminal."""
import os
import secrets
from getpass import getpass
from urllib.parse import parse_qs, urlencode, urlsplit

from VaultSentinelPlatform.vault.operations import session_manager


def main():
    member = os.environ["RAHOOL_MEMBERSHIP_ID"]
    if not member.isascii() or not member.isdigit():
        raise SystemExit("RAHOOL_MEMBERSHIP_ID must be a Destiny membership ID.")
    manager = session_manager(member)
    redirect = urlsplit(manager.redirect_uri)
    if (redirect.scheme not in {"https", "http"} or not redirect.hostname
            or redirect.query or redirect.fragment):
        raise SystemExit("Configure a dedicated registered callback URI without query or fragment.")
    state = secrets.token_urlsafe(32)
    params = urlencode({"client_id": manager.client_id, "response_type": "code", "state": state,
                        "redirect_uri": manager.redirect_uri})
    print("Open this URL and authorize Rahool using the linked owner's account.")
    print(f"https://www.bungie.net/en/OAuth/Authorize?{params}")
    callback = urlsplit(getpass("Paste the full callback URL: "))
    query = parse_qs(callback.query)
    codes = query.get("code", [])
    if (callback._replace(query="", fragment="") != redirect
            or query.get("state") != [state] or len(codes) != 1):
        raise SystemExit("Callback or state did not match the authorization request.")
    manager.exchange_code_for_token(codes[0])
    print("Rahool writer linked.")


if __name__ == "__main__":
    main()
