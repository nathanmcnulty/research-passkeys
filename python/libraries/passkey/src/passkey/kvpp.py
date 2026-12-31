"""Request and observe independent KVPP approvals. No access token transport."""
from urllib.parse import urlsplit
import uuid

import requests


class ApprovalClient:
    def __init__(self, origin):
        u = urlsplit(origin)
        if not (u.scheme == "https" and u.hostname and u.hostname.endswith(".ts.net")
                and origin == "https://" + u.hostname):
            raise ValueError("Expected a tailnet HTTPS origin")
        self.url = origin + "/v1/requests"
        self.session = requests.Session()
        self.session.trust_env = False

    def _call(self, method, path, data=None):
        r = self.session.request(method, self.url + path, json=data, timeout=10, allow_redirects=False)
        if r.status_code != 200:
            raise RuntimeError(f"KVPP request failed ({r.status_code})")
        return r.json()

    def request(self, target, nonce=None):
        return self._call("POST", "", {"target": target, "nonce": str(nonce or uuid.uuid4())})

    def status(self, request_id):
        return self._call("GET", "/" + uuid.UUID(request_id).hex)

    def cancel(self, request_id):
        return self._call("POST", "/" + uuid.UUID(request_id).hex + "/cancel", {})
