#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
leto_fetch.py — LetoVPN fetch + DNS endpoint resolution + GitHub Gist upload.

Temporary mail providers:
  1) Mail.gw (primary; Mail.tm-compatible API)
  2) TempFastMail (fallback; separate API)

GitHub Actions env:
  GIST_TOKEN, GIST_ID
Optional:
  GIST_FILENAME (default: leto.txt)
  GIST_DESCRIPTION (default: LetoVPN subscription)
  DNS_IPV4_FIRST (default: 1)
  TEMP_MAIL_PROVIDER (mailgw | tempfastmail | auto) default: auto
"""

from __future__ import annotations

import argparse
import base64
import ipaddress
import json
import os
import re
import secrets
import socket
import ssl
import string
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from html import unescape
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

LETO = "https://m-app.letovpn.com"
GITHUB_API = "https://api.github.com"
MAIL_GW = "https://api.mail.gw"
TEMPFASTMAIL = "https://tempfastmail.com"
CTX = ssl.create_default_context()
_DNS_CACHE: dict[str, str] = {}


class HTMLTextExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.parts: list[str] = []

    def handle_data(self, data: str) -> None:
        self.parts.append(data)


def http(
    method: str,
    url: str,
    body: Any = None,
    headers: dict | None = None,
    timeout: float = 30,
) -> tuple[int | None, bytes]:
    h = {
        "User-Agent": "Mozilla/5.0",
        "Accept": "application/json, text/plain, */*",
    }
    if headers:
        h.update(headers)

    data = None
    if body is not None:
        if isinstance(body, (dict, list)):
            data = json.dumps(body).encode()
            h.setdefault("Content-Type", "application/json")
        elif isinstance(body, bytes):
            data = body
        else:
            data = str(body).encode()

    req = urllib.request.Request(url, data=data, method=method, headers=h)
    try:
        with urllib.request.urlopen(req, context=CTX, timeout=timeout) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        try:
            return e.code, e.read()
        except Exception:
            return e.code, str(e).encode()
    except Exception as e:
        return None, str(e).encode()


def json_response(status: int | None, raw: bytes, where: str) -> Any:
    if status not in (200, 201):
        detail = raw.decode("utf-8", "replace")[:400]
        raise RuntimeError(f"{where} HTTP {status}: {detail}")
    try:
        return json.loads(raw.decode("utf-8", "replace"))
    except Exception as exc:
        raise RuntimeError(f"{where}: invalid JSON: {raw[:300]!r}") from exc


def resolve_host(host: str) -> str:
    host = str(host or "").strip()
    if not host:
        return host
    try:
        return ipaddress.ip_address(host.strip("[]")).compressed
    except ValueError:
        pass
    if host in _DNS_CACHE:
        return _DNS_CACHE[host]
    infos = socket.getaddrinfo(host, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
    addresses = []
    for info in infos:
        ip = info[4][0].split("%", 1)[0]
        if ip not in addresses:
            addresses.append(ip)
    if not addresses:
        raise OSError(f"DNS returned no addresses for {host}")
    ipv4_first = os.getenv("DNS_IPV4_FIRST", "1").lower() not in ("0", "false", "no")
    preferred = 4 if ipv4_first else 6
    addresses.sort(key=lambda x: ipaddress.ip_address(x).version != preferred)
    result = addresses[0]
    _DNS_CACHE[host] = result
    print(f"      DNS: {host} -> {result}")
    return result


def normalize_endpoint_hosts(configs: list) -> None:
    for item in configs:
        for ob in item.get("outbounds") or []:
            proto = ob.get("protocol")
            settings = ob.get("settings") or {}
            targets = settings.get("vnext") or [] if proto == "vless" else (
                settings.get("servers") or [] if proto == "trojan" else []
            )
            for server in targets:
                original = server.get("address")
                if not original:
                    continue
                try:
                    server["address"] = resolve_host(original)
                except Exception as exc:
                    print(f"      DNS WARNING: {original}: {exc}")


# ---------------------------------------------------------------------------
# Temporary mail providers
# ---------------------------------------------------------------------------

class TempMail:
    email: str

    def list_messages(self) -> list[dict]:
        raise NotImplementedError

    def read(self, msg_id: str) -> dict:
        raise NotImplementedError


class MailGw(TempMail):
    """Mail.gw API; compatible with the Mail.tm API used by the old script."""

    def __init__(self) -> None:
        st, raw = http("GET", f"{MAIL_GW}/domains")
        data = json_response(st, raw, "Mail.gw domains")
        domains = data.get("hydra:member") or []
        active = [d.get("domain") for d in domains if d.get("domain") and d.get("isActive", True)]
        if not active:
            raise RuntimeError("Mail.gw: no active domains")

        errors = []
        for domain in active:
            user = "".join(secrets.choice(string.ascii_lowercase + string.digits) for _ in range(13))
            self.password = "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(24))
            self.email = f"{user}@{domain}"
            st, raw = http(
                "POST", f"{MAIL_GW}/accounts",
                {"address": self.email, "password": self.password},
                timeout=30,
            )
            if st not in (200, 201):
                errors.append(f"{domain}: HTTP {st} {raw[:160]!r}")
                continue

            st, raw = http(
                "POST", f"{MAIL_GW}/token",
                {"address": self.email, "password": self.password},
                timeout=30,
            )
            if st == 200:
                token_data = json_response(st, raw, "Mail.gw token")
                self.token = token_data["token"]
                return
            errors.append(f"{domain}: token HTTP {st} {raw[:160]!r}")

        raise RuntimeError("Mail.gw account creation failed: " + "; ".join(errors))

    def _auth(self) -> dict:
        return {"Authorization": f"Bearer {self.token}"}

    def list_messages(self) -> list[dict]:
        st, raw = http("GET", f"{MAIL_GW}/messages", headers=self._auth(), timeout=25)
        if st != 200:
            print(f"      Mail.gw inbox HTTP {st}: {raw[:160]!r}")
            return []
        data = json.loads(raw.decode("utf-8", "replace"))
        return [
            {
                "id": str(m.get("id") or ""),
                "from": _addr_of(m.get("from")),
                "subject": str(m.get("subject") or ""),
                "intro": str(m.get("intro") or ""),
            }
            for m in (data.get("hydra:member") or [])
        ]

    def read(self, msg_id: str) -> dict:
        st, raw = http(
            "GET", f"{MAIL_GW}/messages/{urllib.parse.quote(msg_id, safe='')}",
            headers=self._auth(), timeout=25,
        )
        if st != 200:
            return {}
        m = json.loads(raw.decode("utf-8", "replace"))
        html = m.get("html") or ""
        if isinstance(html, list):
            html = "\n".join(str(x) for x in html)
        return {
            "id": str(m.get("id") or msg_id),
            "from": _addr_of(m.get("from")),
            "subject": str(m.get("subject") or ""),
            "text": str(m.get("text") or ""),
            "html": str(html),
        }


class TempFastMail(TempMail):
    """TempFastMail API: inbox UUID is the secret used to access its messages."""

    def __init__(self) -> None:
        st, raw = http("POST", f"{TEMPFASTMAIL}/api/email-box", timeout=30)
        data = json_response(st, raw, "TempFastMail create")
        self.email = str(data.get("email") or "")
        self.inbox_uuid = str(data.get("uuid") or "")
        if not self.email or not self.inbox_uuid:
            raise RuntimeError(f"TempFastMail returned incomplete inbox data: {data!r}")

    def list_messages(self) -> list[dict]:
        url = f"{TEMPFASTMAIL}/api/email-box/{urllib.parse.quote(self.inbox_uuid, safe='')}/emails"
        st, raw = http("GET", url, timeout=25)
        if st != 200:
            print(f"      TempFastMail inbox HTTP {st}: {raw[:160]!r}")
            return []
        data = json.loads(raw.decode("utf-8", "replace"))
        if not isinstance(data, list):
            return []
        return [
            {
                "id": str(m.get("uuid") or ""),
                "from": str(m.get("from") or ""),
                "subject": str(m.get("subject") or ""),
                "intro": "",
            }
            for m in data
        ]

    def read(self, msg_id: str) -> dict:
        url = (
            f"{TEMPFASTMAIL}/api/email-box/"
            f"{urllib.parse.quote(self.inbox_uuid, safe='')}/email/"
            f"{urllib.parse.quote(msg_id, safe='')}"
        )
        st, raw = http("GET", url, timeout=25)
        if st != 200:
            return {}
        m = json.loads(raw.decode("utf-8", "replace"))
        return {
            "id": str(m.get("uuid") or msg_id),
            "from": str(m.get("from") or ""),
            "subject": str(m.get("subject") or ""),
            "text": str(m.get("text") or ""),
            "html": str(m.get("html") or ""),
        }


def _addr_of(from_field: Any) -> str:
    if isinstance(from_field, dict):
        return str(from_field.get("address") or from_field.get("name") or "")
    return str(from_field or "")


def make_temp_mail(provider: str = "auto") -> TempMail:
    provider = (provider or "auto").lower().strip()
    aliases = {
        "mailgw": "mailgw", "mail.gw": "mailgw", "gw": "mailgw",
        "tempfastmail": "tempfastmail", "tempfast": "tempfastmail",
    }
    if provider == "auto":
        order = ["mailgw", "tempfastmail"]
    else:
        normalized = aliases.get(provider)
        if not normalized:
            raise RuntimeError(f"Unknown TEMP_MAIL_PROVIDER: {provider}")
        order = [normalized]

    errors = []
    for name in order:
        try:
            box = MailGw() if name == "mailgw" else TempFastMail()
            print(f"    provider={name}  email={box.email}")
            return box
        except Exception as exc:
            errors.append(f"{name}: {exc}")
            print(f"    ! {name} failed: {exc}")
    raise RuntimeError("All temporary mail providers failed: " + "; ".join(errors))


# ---------------------------------------------------------------------------
# LetoVPN auth and OTP
# ---------------------------------------------------------------------------

def request_otp(email: str) -> None:
    status, raw = http(
        "POST", f"{LETO}/api/v1/auth/otp/request", {"email": email},
        {"Content-Type": "application/json", "User-Agent": "okhttp/4.12.0"},
        timeout=45,
    )
    if status is None:
        raise RuntimeError(f"otp/request network error: {raw.decode('utf-8', 'replace')[:300]}")
    if status not in (200, 201, 202, 204, 429):
        raise RuntimeError(f"otp/request HTTP {status}: {raw.decode('utf-8', 'replace')[:500]}")
    if status == 429:
        print("    OTP request returned HTTP 429; checking mailbox anyway")
    else:
        print(f"    OTP requested (HTTP {status})")


def _html_to_text(body: str) -> str:
    body = unescape(body or "")
    body = body.replace("\u00a0", " ").replace("\u200b", "").replace("\ufeff", "")
    body = re.sub(r"(?i)<br\s*/?>", "\n", body)
    body = re.sub(r"(?i)</p>", "\n", body)
    parser = HTMLTextExtractor()
    try:
        parser.feed(body)
        extracted = " ".join(parser.parts)
        if extracted.strip():
            body = extracted
    except Exception:
        body = re.sub(r"<[^>]+>", " ", body)
    body = unescape(body)
    return re.sub(r"\s+", " ", body).strip()


def _message_body(msg: dict) -> str:
    for key in ("text", "html", "body", "mail_body", "intro"):
        val = msg.get(key)
        if isinstance(val, str) and val.strip():
            return _html_to_text(val)
        if isinstance(val, list):
            joined = "\n".join(str(x) for x in val if x)
            if joined.strip():
                return _html_to_text(joined)
    return ""


def _extract_otp(body: str) -> str | None:
    if not body:
        return None
    text = re.sub(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", " ", body, flags=re.I)
    text = re.sub(r"https?://\S+", " ", text, flags=re.I)
    patterns = (
        r"(?:verification\s*code|verify\s*code|security\s*code|"
        r"one[\s-]*time\s*code|login\s*code|otp|"
        r"код\s*(?:подтверждения|доступа)?|код\s*верификации|подтверждения)"
        r"[^0-9]{0,80}(\d{6})(?!\d)",
        r"(?:code|код)[^0-9]{0,30}(\d{6})(?!\d)",
    )
    for pattern in patterns:
        match = re.search(pattern, text, re.I)
        if match:
            return match.group(1)
    matches = re.findall(r"(?<!\d)(\d{6})(?!\d)", text)
    if len(matches) == 1:
        return matches[0]
    if len(matches) > 1:
        filtered = [code for code in matches if len(set(code)) > 1]
        if len(filtered) == 1:
            return filtered[0]
        print(f"      Multiple six-digit values: {matches[:5]} — taking first non-trivial")
        return filtered[0] if filtered else matches[0]
    return None


def wait_otp(box: TempMail, timeout: int = 180) -> str:
    deadline = time.time() + timeout
    seen: set[str] = set()
    print(f"    Waiting up to {timeout}s for LetoVPN email at {box.email}...")
    while time.time() < deadline:
        try:
            messages = box.list_messages()
        except Exception as exc:
            print(f"      inbox error: {exc}")
            time.sleep(5)
            continue

        for meta in messages:
            mid = str(meta.get("id") or "")
            if not mid or mid in seen:
                continue
            try:
                full = box.read(mid)
            except Exception as exc:
                print(f"      read error {mid}: {exc}")
                continue

            sender = str(full.get("from") or meta.get("from") or "")
            subject = str(full.get("subject") or meta.get("subject") or "")
            body = _message_body(full) or _html_to_text(str(meta.get("intro") or ""))
            print(f"    mail: {sender} | {subject}")
            print(f"      body length: {len(body)}")
            safe = re.sub(r"\d", "*", body)
            print(f"      body preview: {safe[:300]}")

            otp = _extract_otp(body)
            if otp:
                print(f"      OTP extracted: {otp[0]}****")
                return otp
            seen.add(mid)
        time.sleep(5)

    raise RuntimeError(
        f"OTP timeout after {timeout}s for {box.email}. "
        "Try TEMP_MAIL_PROVIDER=tempfastmail or another temporary mail domain."
    )


def verify_otp(email: str, code: str) -> str:
    status, raw = http(
        "POST", f"{LETO}/api/v1/auth/otp/verify",
        {"email": email, "code": code},
        {"Content-Type": "application/json", "User-Agent": "okhttp/4.12.0"},
        timeout=45,
    )
    text = raw.decode("utf-8", "replace")
    if status != 200:
        raise RuntimeError(f"otp/verify HTTP {status}: {text[:500]}")
    result = json.loads(text)
    token = result.get("token")
    if not token:
        raise RuntimeError(f"No token in verify response: {text[:500]}")
    return token


def get_subscription(token: str) -> dict:
    status, raw = http(
        "GET", f"{LETO}/api/v1/subscription",
        headers={"Authorization": f"Bearer {token}", "User-Agent": "okhttp/4.12.0"},
        timeout=45,
    )
    if status != 200:
        raise RuntimeError(f"subscription HTTP {status}: {raw[:500]!r}")
    return json.loads(raw.decode("utf-8", "replace"))


def hwid_from_token(token: str) -> str:
    try:
        payload_part = token.split(".")[1]
        payload_part += "=" * (-len(payload_part) % 4)
        payload = json.loads(base64.urlsafe_b64decode(payload_part.encode()))
        return payload.get("sub") or str(uuid.uuid4())
    except Exception:
        return str(uuid.uuid4())


def fetch_configs(sub_url: str, hwid: str) -> list:
    status, raw = http(
        "GET", sub_url,
        headers={
            "User-Agent": "Happ/1",
            "x-hwid": hwid,
            "x-device-os": "Android",
            "x-ver-os": "13",
            "x-device-model": "Pixel 7",
            "x-appName": "letoAndroid/1.2.4",
        },
        timeout=60,
    )
    if status != 200:
        raise RuntimeError(f"sub fetch HTTP {status}: {raw[:300]!r}")
    text = raw.decode("utf-8", "replace")
    if text.strip().startswith("dmxlc3M") or "App not supported" in text:
        raise RuntimeError("Remnawave blocked client — check subscription headers")
    data = json.loads(text)
    if not isinstance(data, list):
        raise RuntimeError(f"Unexpected config type: {type(data).__name__}")
    return data


# ---------------------------------------------------------------------------
# URI conversion
# ---------------------------------------------------------------------------

def outbound_to_uri(ob: dict, remark: str) -> str | None:
    proto = ob.get("protocol")
    if proto == "vless":
        settings = ob.get("settings") or {}
        vnext = (settings.get("vnext") or [{}])[0]
        users = (vnext.get("users") or [{}])[0]
        stream = ob.get("streamSettings") or {}
        security = stream.get("security") or "none"
        network = stream.get("network") or "tcp"
        query: dict[str, str] = {
            "encryption": users.get("encryption", "none"),
            "type": network,
            "security": security,
        }
        if users.get("flow"):
            query["flow"] = users["flow"]
        if security == "reality":
            reality = stream.get("realitySettings") or {}
            query["pbk"] = reality.get("publicKey") or ""
            server_name = reality.get("serverName") or ""
            if not server_name and isinstance(reality.get("serverNames"), list) and reality["serverNames"]:
                server_name = reality["serverNames"][0]
            if server_name:
                query["sni"] = server_name
            query["fp"] = reality.get("fingerprint") or "chrome"
            short_id = reality.get("shortId") or ""
            if isinstance(short_id, list):
                short_id = short_id[0] if short_id else ""
            if short_id:
                query["sid"] = short_id
        elif security == "tls":
            tls = stream.get("tlsSettings") or {}
            if tls.get("serverName"):
                query["sni"] = tls["serverName"]
            query["fp"] = tls.get("fingerprint") or "chrome"
        if network == "ws":
            ws = stream.get("wsSettings") or {}
            query["path"] = ws.get("path") or "/"
            headers = ws.get("headers") or {}
            host = headers.get("Host") or headers.get("host")
            if host:
                query["host"] = host
        if network in ("xhttp", "httpupgrade"):
            transport = stream.get("xhttpSettings") or stream.get("httpupgradeSettings") or {}
            if transport.get("path"):
                query["path"] = transport["path"]
            if transport.get("host"):
                query["host"] = transport["host"]
            if transport.get("mode"):
                query["mode"] = transport["mode"]
        address, port, user_id = vnext.get("address"), vnext.get("port"), users.get("id")
        if address and port and user_id:
            uri_host = f"[{address}]" if ":" in str(address) else str(address)
            return (
                f"vless://{user_id}@{uri_host}:{port}"
                f"?{urllib.parse.urlencode(query)}"
                f"#{urllib.parse.quote(remark)}"
            )

    elif proto == "trojan":
        settings = ob.get("settings") or {}
        servers = (settings.get("servers") or [{}])[0]
        stream = ob.get("streamSettings") or {}
        security = stream.get("security") or "tls"
        network = stream.get("network") or "tcp"
        query = {"security": security, "type": network}
        tls_settings = stream.get("tlsSettings") or stream.get("realitySettings") or {}
        if tls_settings.get("serverName"):
            query["sni"] = tls_settings["serverName"]
        if security == "reality":
            reality = stream.get("realitySettings") or {}
            if reality.get("publicKey"):
                query["pbk"] = reality["publicKey"]
            query["fp"] = reality.get("fingerprint") or "chrome"
        address, port, password = servers.get("address"), servers.get("port"), servers.get("password")
        if address and port and password:
            uri_host = f"[{address}]" if ":" in str(address) else str(address)
            return (
                f"trojan://{password}@{uri_host}:{port}"
                f"?{urllib.parse.urlencode(query)}"
                f"#{urllib.parse.quote(remark)}"
            )
    return None


def configs_to_uris(configs: list) -> list[str]:
    uris = []
    for item in configs:
        remark = item.get("remarks") or "leto"
        for outbound in item.get("outbounds") or []:
            if outbound.get("protocol") in ("freedom", "blackhole", "dns", "block", "direct"):
                continue
            uri = outbound_to_uri(outbound, remark)
            if uri:
                uris.append(uri)
                break
    return uris


# ---------------------------------------------------------------------------
# GitHub Gist
# ---------------------------------------------------------------------------

def upload_gist(content: str) -> None:
    token = os.getenv("GIST_TOKEN", "").strip()
    gist_id = os.getenv("GIST_ID", "").strip()
    if not token or not gist_id:
        print("[Gist] GIST_TOKEN/GIST_ID not set — upload skipped")
        return
    filename = os.getenv("GIST_FILENAME", "leto.txt").strip() or "leto.txt"
    description = os.getenv("GIST_DESCRIPTION", "LetoVPN subscription")
    payload = {"description": description, "files": {filename: {"content": content}}}
    status, raw = http(
        "PATCH", f"{GITHUB_API}/gists/{gist_id}", payload,
        {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "leto-fetch-action",
        },
        timeout=30,
    )
    if status != 200:
        raise RuntimeError(f"Gist upload failed ({status}): {raw.decode('utf-8', 'replace')[:500]}")
    result = json.loads(raw.decode("utf-8", "replace"))
    print(f"[Gist] Updated: {result.get('html_url', 'success')}")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(description="LetoVPN fetch via temporary email")
    parser.add_argument("-o", "--out", default="leto_out")
    parser.add_argument("--otp-timeout", type=int, default=180)
    parser.add_argument(
        "--provider",
        default=os.getenv("TEMP_MAIL_PROVIDER", "auto"),
        help="mailgw | tempfastmail | auto",
    )
    args = parser.parse_args()

    output = Path(args.out)
    output.mkdir(parents=True, exist_ok=True)

    print("[1] temporary email...")
    box = make_temp_mail(args.provider)
    (output / "email.txt").write_text(box.email + "\n", encoding="utf-8")

    print("[2] otp/request...")
    request_otp(box.email)

    print("[3] wait OTP mail...")
    otp = wait_otp(box, timeout=args.otp_timeout)
    (output / "otp.txt").write_text(otp + "\n", encoding="utf-8")

    print("[4] otp/verify...")
    token = verify_otp(box.email, otp)
    print(f"    token={token[:12]}...")
    (output / "token.txt").write_text(token + "\n", encoding="utf-8")

    print("[5] subscription...")
    subscription = get_subscription(token)
    (output / "subscription.json").write_text(
        json.dumps(subscription, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print(
        f"    status={subscription.get('subscriptionStatus')} "
        f"trial={subscription.get('isTrial')}"
    )

    sub_url = subscription.get("subscriptionUrl")
    if not sub_url:
        raise RuntimeError("No subscriptionUrl in subscription response")

    hwid = hwid_from_token(token)
    print(f"[6] fetch configs hwid={hwid}...")
    configs = fetch_configs(sub_url, hwid)

    print("[7] resolve endpoint hostnames to IP...")
    normalize_endpoint_hosts(configs)
    (output / "configs.json").write_text(
        json.dumps(configs, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print(f"    nodes={len(configs)}")
    for config in configs:
        print(f"      - {config.get('remarks')}")

    uris = configs_to_uris(configs)
    if not uris:
        raise RuntimeError("No VLESS/Trojan URI generated")

    uri_text = "\n".join(uris) + "\n"
    (output / "uris.txt").write_text(uri_text, encoding="utf-8")
    print(f"\n[+] {len(uris)} URI -> {output / 'uris.txt'}")
    for uri in uris[:5]:
        print(" ", uri[:120])
    if len(uris) > 5:
        print(f"  ... +{len(uris) - 5} more")

    print("[8] upload to GitHub Gist...")
    upload_gist(uri_text)


if __name__ == "__main__":
    main()
