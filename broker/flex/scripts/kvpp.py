"""Use supported Azure CLI sign-in without exporting a token or session."""
import json
import re
import subprocess
import uuid


class KvppClient:
    def __init__(self, function, audience):
        if not re.fullmatch(r"kvpp-api-[a-z0-9]+", function):
            raise ValueError("Unexpected Function name")
        self.url = f"https://{function}.azurewebsites.net/v1/"
        self.resource = "api://" + str(uuid.UUID(audience))

    def _call(self, path, body=None):
        args = ["az", "rest", "--resource", self.resource, "--url", self.url + path,
                "--only-show-errors", "-o", "json"]
        if body is not None:
            args.extend(["--method", "post", "--headers", "Content-Type=application/json", "--body", json.dumps(body)])
        return json.loads(subprocess.check_output(args, timeout=60))

    def health(self):
        return self._call("health")

    def request(self, target="Pilot", nonce=None):
        return self._call("requests", dict(nonce=str(nonce or uuid.uuid4()), target=target))

    def status(self, rid):
        return self._call("requests/" + uuid.UUID(rid).hex)

    def cancel(self, rid):
        return self._call("requests/" + uuid.UUID(rid).hex + "/cancel", {})

    def catalog(self, history=False):
        """Reviewer-only metadata, never credentials or secret values."""
        return self._call("catalog/history" if history else "catalog")

    def update_catalog(self, account, revision, action, *, record_id=None,
                       key_id=None, observed_sign_count=None):
        if action not in ("import", "replace", "suspend", "resume", "retire", "reconcile"):
            raise ValueError("Unsupported catalog action")
        payload = dict(action=action, revision=revision, account=str(uuid.UUID(account)))
        if action in ("import", "replace"):
            if not isinstance(key_id, str) or not re.fullmatch(
                    r"https://[a-z0-9-]+\.vault\.azure\.net/keys/[a-zA-Z0-9-]{1,127}/[a-f0-9]{32}", key_id):
                raise ValueError("Expected a versioned Key Vault key identifier")
            if type(observed_sign_count) is not int or not 0 <= observed_sign_count <= 0xffffffff:
                raise ValueError("Expected a public registration counter snapshot")
            payload.update(recordId=str(uuid.UUID(record_id)), keyId=key_id,
                           observedSignCount=observed_sign_count)
        elif any(v is not None for v in (record_id, key_id, observed_sign_count)):
            raise ValueError("Only new records accept metadata")
        return self._call("catalog", payload)
