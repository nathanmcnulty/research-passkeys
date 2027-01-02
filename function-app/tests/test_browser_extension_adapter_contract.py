import json
import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
POWERSHELL = ROOT / "function-app/powershell/keyvault-passkey-http"
PYTHON = ROOT / "function-app/python/keyvault-passkey-http"


class BrowserExtensionAdapterContractTests(unittest.TestCase):
    def test_python_and_powershell_expose_the_same_function_names(self):
        powershell_names = {
            path.parent.name
            for path in (POWERSHELL / "src").glob("*/function.json")
        }
        python_source = (PYTHON / "src/function_app.py").read_text(encoding="utf-8")
        python_names = set(re.findall(r'@app\.function_name\(name="([^"]+)"\)', python_source))
        self.assertEqual(powershell_names, python_names)

    def test_powershell_browser_routes_are_easy_auth_only(self):
        expected = {
            "ListPasskeyCatalogRecords": ("passkeys", "get"),
            "GetPasskeyCatalogRecord": ("passkeys/{recordId}", "get"),
            "GetPasskeyBrowserContext": ("passkeys/{recordId}/browser-context", "get"),
            "DeletePasskeyCatalogRecord": ("passkeys/{recordId}", "delete"),
            "AssertWithStoredPasskey": ("passkeys/{recordId}/assert", "post"),
        }
        for name, (route, method) in expected.items():
            payload = json.loads((POWERSHELL / "src" / name / "function.json").read_text(encoding="utf-8"))
            trigger = next(binding for binding in payload["bindings"] if binding["type"] == "httpTrigger")
            self.assertEqual(trigger["authLevel"], "anonymous")
            self.assertEqual(trigger["route"], route)
            self.assertIn(method, trigger["methods"])

    def test_queue_ingress_keeps_function_keys(self):
        for name in ("QueueEntraPasskeyRegistrationViaEstsAuth", "QueueOktaPasskeyRegistrationViaIdxSession"):
            payload = json.loads((POWERSHELL / "src" / name / "function.json").read_text(encoding="utf-8"))
            trigger = next(binding for binding in payload["bindings"] if binding["type"] == "httpTrigger")
            self.assertEqual(trigger["authLevel"], "function")

    def test_both_templates_require_easy_auth_for_queue_ingress(self):
        for sample in (POWERSHELL, PYTHON):
            template = (sample / "infra/main.bicep").read_text(encoding="utf-8")
            self.assertIn("name: 'authsettingsV2'", template)
            self.assertIn("requireAuthentication: true", template)
            self.assertIn("unauthenticatedClientAction: 'Return401'", template)
            self.assertIn("param browserExtensionClientId string", template)
            # Explicit emptiness clears historical Queue bypasses on an existing app.
            self.assertIn("excludedPaths: []", template)
            # App Service can report alternate providers enabled by default even
            # when they have no registration; the effective gate rejects them.
            self.assertIn("configFilePath: null", template)
            self.assertIn("customOpenIdConnectProviders: {}", template)
            for provider in ("apple", "azureStaticWebApps", "facebook", "gitHub", "google", "legacyMicrosoftAccount", "twitter"):
                self.assertIn(f"{provider}: {{ enabled: false }}", template)

    def test_catalog_records_and_status_are_bound_to_easy_auth_owner(self):
        python_source = (PYTHON / "src/function_app.py").read_text(encoding="utf-8")
        powershell_helper = (POWERSHELL / "src/shared/PasskeyFunctionHelpers.ps1").read_text(encoding="utf-8")
        schema = json.loads((ROOT / "contracts/passkey-catalog-record.schema.json").read_text(encoding="utf-8"))

        self.assertIn('def _get_caller_identity', python_source)
        self.assertIn('def _require_record_owner', python_source)
        self.assertIn('"owner": _get_caller_identity(req)', python_source)
        self.assertIn('function Get-PasskeyCallerIdentity', powershell_helper)
        self.assertIn('function Assert-PasskeyRecordOwner', powershell_helper)
        self.assertIn("$record.owner = $Owner", powershell_helper)
        self.assertEqual(schema["properties"]["schemaVersion"]["const"], "2")
        self.assertIn("owner", schema["required"])

    def test_assertion_routes_support_optional_up_uv_passthrough_with_warning(self):
        source = (PYTHON / "src/function_app.py").read_text(encoding="utf-8")
        self.assertIn('route="passkeys/{recordId}/assert"', source)
        self.assertIn('user_present = body.get("userPresent", True)', source)
        self.assertIn('user_verified = body.get("userVerified", True)', source)
        self.assertIn('logger.warning(warning_text)', source)
        self.assertIn('_no_store_response(200, result_body)', source)
        self.assertNotIn('route="signDigest"', source)

        powershell = (POWERSHELL / "src/AssertWithStoredPasskey/run.ps1").read_text(encoding="utf-8")
        self.assertIn("$userPresent = $true", powershell)
        self.assertIn("$userVerified = $true", powershell)
        self.assertIn("Write-Warning $warningText", powershell)
        self.assertIn("-NoStore", powershell)
        self.assertIn("-IncludeETag", powershell)
        self.assertIn("$record = $entity.Record", powershell)
        self.assertIn("$etag = [string]$entity.ETag", powershell)
        self.assertIn("-ETag $etag", powershell)
        self.assertIn("$record.ContainsKey('signatureAlgorithm')", powershell)

    def test_software_registrations_do_not_claim_authenticator_provenance(self):
        sources = [
            ROOT / "python/libraries/passkey/src/passkey/entra_registration.py",
            ROOT / "python/libraries/passkey/src/passkey/okta.py",
            ROOT / "powershell/scripts/entra/Register-EntraKeyVaultPasskey.ps1",
            ROOT / "powershell/scripts/okta/Register-OktaKeyVaultPasskeyViaIdxSession.ps1",
            ROOT / "browser-extensions/keyvault-passkey-provider/src/background.ts",
            PYTHON / "src/passkey/entra_registration.py",
            PYTHON / "src/passkey/okta.py",
            POWERSHELL / "src/shared/passkey-assets/scripts/entra/Register-EntraKeyVaultPasskey.ps1",
            POWERSHELL / "src/shared/passkey-assets/scripts/okta/Register-OktaKeyVaultPasskeyViaIdxSession.ps1",
        ]
        combined = "\n".join(path.read_text(encoding="utf-8") for path in sources)

        self.assertNotIn('"fmt", "packed"', combined)
        self.assertNotIn("fmt      = 'packed'", combined)
        self.assertNotIn("CreateSelfSigned", combined)
        self.assertNotIn("authenticator           = 'cross-platform'", combined)
        self.assertNotIn("transports              = 'usb'", combined)
        self.assertIn('"fmt", "none"', combined)
        self.assertIn("fmt      = 'none'", combined)

    def test_python_exposes_browser_context_and_delete_routes(self):
        source = (PYTHON / "src" / "function_app.py").read_text(encoding="utf-8")
        self.assertIn('route="passkeys/{recordId}/browser-context"', source)
        self.assertIn('route="passkeys/{recordId}", methods=["DELETE"]', source)
        self.assertIn('"userAgent": user_agent', source)

    def test_delete_routes_remove_catalog_context_and_signing_key(self):
        powershell_source = (POWERSHELL / "src/shared/PasskeyFunctionHelpers.ps1").read_text(encoding="utf-8")
        powershell_route = (POWERSHELL / "src/DeletePasskeyCatalogRecord/run.ps1").read_text(encoding="utf-8")
        python_source = (PYTHON / "src/function_app.py").read_text(encoding="utf-8")
        self.assertIn("function Remove-PasskeyKeyVaultKey", powershell_source)
        self.assertIn("function Remove-PasskeyCatalogRecord", powershell_source)
        self.assertIn("Remove-PasskeyKeyVaultSecret", powershell_route)
        self.assertIn("Remove-PasskeyKeyVaultKey", powershell_route)
        self.assertIn("_delete_key_vault_secret", python_source)
        self.assertIn("_delete_key_vault_key", python_source)
        self.assertIn("_delete_catalog_record", python_source)

    def test_deployment_preserves_single_graph_permission_as_an_array(self):
        deploy = (ROOT / "scripts/deployment/Deploy-FunctionSample.ps1").read_text(encoding="utf-8")
        self.assertIn("ConvertTo-Json -InputObject $GraphDelegatedPermissions", deploy)
        self.assertNotIn("$GraphDelegatedPermissions | ConvertTo-Json", deploy)

    def test_deployments_default_to_production_and_least_privilege_blob_access(self):
        deploy = (ROOT / "scripts/deployment/Deploy-FunctionSample.ps1").read_text(encoding="utf-8")
        self.assertIn("[string]$DeploymentProfile = 'production'", deploy)
        for sample in (POWERSHELL, PYTHON):
            template = (sample / "infra/main.bicep").read_text(encoding="utf-8")
            parameters = json.loads((sample / "infra/main.parameters.sample.json").read_text(encoding="utf-8"))
            self.assertIn("param deploymentProfile string = 'production'", template)
            self.assertNotIn("storageBlobDataOwnerRoleId", template)
            self.assertIn("userAssignedIdentity.id, storageBlobDataContributorId", template)
            self.assertEqual(parameters["parameters"]["deploymentProfile"]["value"], "production")


if __name__ == "__main__":
    unittest.main()
