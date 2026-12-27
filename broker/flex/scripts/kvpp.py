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
