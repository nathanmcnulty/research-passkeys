"""KVPP approval service. Only the dedicated host terminates TLS."""
import argparse

import ipaddress
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import webauthn as wa
from webauthn.helpers.exceptions import WebAuthnException
from webauthn.helpers.structs import (AuthenticatorSelectionCriteria, PublicKeyCredentialDescriptor,
                                       UserVerificationRequirement as UV)
from state import Store, Conflict, label


def authenticator(host):
    def verify(op, challenge, response):
        enroll = op["credential"] is None
        if response is None:
            if enroll:
                opts = wa.generate_registration_options(
                    rp_id=host, rp_name="KVPP operator", user_name="Operator",
                    user_id=os.urandom(32), challenge=challenge,
                    authenticator_selection=AuthenticatorSelectionCriteria(user_verification=UV.REQUIRED))
            else:
                opts = wa.generate_authentication_options(
                    rp_id=host, challenge=challenge, user_verification=UV.REQUIRED,
                    allow_credentials=[PublicKeyCredentialDescriptor(id=bytes.fromhex(op["credential"]))])
            return json.loads(wa.options_to_json(opts))
        args = dict(credential=response, expected_rp_id=host, expected_origin="https://" + host,
                    expected_challenge=challenge, require_user_verification=True)
        if enroll:
            result = wa.verify_registration_response(**args)
            return result.credential_id.hex(), result.credential_public_key.hex(), result.sign_count
        result = wa.verify_authentication_response(**args, credential_public_key=bytes.fromhex(op["pub"]),
                                                   credential_current_sign_count=op["counter"])
        if result.credential_id.hex() != op["credential"]:
            raise PermissionError()
        return op["credential"], op["pub"], result.new_sign_count
    return verify


def whois(ip):
    data = subprocess.check_output(["tailscale", "whois", "--json", str(ipaddress.ip_address(ip))],
                                   timeout=4, stderr=subprocess.DEVNULL)
    node = json.loads(data)["Node"]
    if node.get("Expired") or not node.get("StableID"):
        raise PermissionError()
    return label(node["StableID"])


class Handler(BaseHTTPRequestHandler):
    timeout = 10
    server_version = "KVPP"
    sys_version = ""

    def log_message(self, *args):
        pass  # Never log URLs, credentials or request bodies.

    def route(self, node, data):
        s = self.server.store
        path = self.path
        post = self.command == "POST"
        if not post and path == "/v1/inbox" and node == self.server.director:
            return s.dashboard()
        if post and path == "/v1/requests" and set(data) == {"nonce", "target"}:
            return s.get(node, s.request(node, data["target"], data["nonce"]))
        match = re.fullmatch(r"/v1/requests/([a-f0-9]{32})(/cancel)?", path)
        if match and post == bool(match[2]):
            return s.get(node, match[1], cancel=post)
        with s.tx() as db:
            if not db.execute("SELECT 1 FROM operator WHERE node=?", (node,)).fetchone():
                raise PermissionError()
            if not post and re.fullmatch(r"/review/(enroll|[a-f0-9]{32})", path):
                return Path(__file__).with_name("review.html").read_bytes()
            if not post and path == "/review.js":
                return Path(__file__).with_name("review.js").read_bytes()
            if not post and re.fullmatch(r"/v1/review/[a-f0-9]{32}", path):
                return s.row(db, path.rsplit("/", 1)[1])
        if post and path in ("/v1/begin", "/v1/finish"):
            subject = data["subject"]
            if not re.fullmatch(r"enroll|[a-f0-9]{32}:(approved|denied|revoked)", subject):
                raise ValueError()
            response = data["credential"] if path.endswith("finish") else None
            if path.endswith("finish") and not isinstance(response, dict):
                raise ValueError()
            return s.confirm(node, subject, authenticator(self.server.host), response)
        raise PermissionError()

    def handle_request(self):
        status = 200
        try:
            if self.headers.get("Host") != self.server.host:
                raise PermissionError()
            origin = self.headers.get("Origin")
            if origin and origin != "https://" + self.server.host:
                raise PermissionError()
            data = {}
            if self.command == "POST":
                size = int(self.headers.get("Content-Length", 0))
                if not 0 < size <= 65536 or self.headers.get_content_type() != "application/json":
                    raise ValueError()
                data = json.loads(self.rfile.read(size))
                if not isinstance(data, dict):
                    raise ValueError()
            result = self.route(whois(self.client_address[0]), data)
        except (PermissionError, WebAuthnException):
            status, result = 403, {"error": "denied"}
        except Conflict:
            status, result = 409, {"error": "conflict"}
        except (ValueError, TypeError, KeyError):
            status, result = 400, {"error": "invalid"}
        except Exception:
            status, result = 503, {"error": "unavailable"}
        mime = "application/json"
        if isinstance(result, bytes):
            mime = "text/javascript" if self.path == "/review.js" else "text/html"
        else:
            result = json.dumps(result).encode()
        self.send_response(status)
        self.send_header("Content-Type", mime + "; charset=utf-8")
        self.send_header("Content-Length", str(len(result)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(result)

    do_POST = do_GET = handle_request


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument("--db", default="/var/lib/kvpp/state.db")
    parser.add_argument("action", choices=["serve", "assign", "revoke", "enroll-device", "remove-device",
                                            "activate", "suspend", "retire", "inventory", "reconcile"])
    parser.add_argument("args", nargs="*")
    opts = parser.parse_args()
    store = Store(opts.db)
    action, args = opts.action, opts.args
    if action == "assign":
        node, account = args
        store.assign(node, account)
    elif action == "revoke":
        node, = args
        store.assign(node)
    elif action in ("enroll-device", "remove-device"):
        node, = args
        if node == os.environ["KVPP_DIRECTOR"]:
            raise ValueError("Use a separate operator device")
        store.operator(node, action == "enroll-device")
    elif action == "activate":
        account, kid = args
        from azure_sync import check_key
        check_key(kid)
        store.credential(account, "activate", kid)
    elif action in ("suspend", "retire"):
        account, = args
        store.credential(account, "suspended" if action == "suspend" else "retired")
    elif action == "inventory":
        print(json.dumps(store.dashboard()))
    elif action == "reconcile":
        from azure_sync import reconcile
        reconcile(store)
    else:
        ip = subprocess.check_output(["tailscale", "ip", "-4"], text=True).strip()
        if ipaddress.ip_address(ip) not in ipaddress.ip_network("100.64.0.0/10"):
            raise ValueError("Tailnet address required")
        server = ThreadingHTTPServer((ip, 443), Handler)
        server.host = os.environ["KVPP_HOST"]
        server.director = label(os.environ["KVPP_DIRECTOR"])
        server.store = store
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain("/etc/kvpp/server.crt", "/etc/kvpp/server.key")
        server.socket = ctx.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
        server.serve_forever()


if __name__ == "__main__":
    main()
