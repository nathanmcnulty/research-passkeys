from __future__ import annotations

import base64
import hashlib
import html
import json
import re
import secrets
import uuid
import warnings
from collections import OrderedDict
from dataclasses import dataclass
from datetime import UTC, datetime
from urllib.parse import quote, urlencode, urljoin, urlparse

CLIENT_ID = "19db86c3-b2b9-44cc-b339-36da233a3be2"
REDIRECT_URI = "https://mysignins.microsoft.com"
RP_ID = "login.microsoft.com"
TOKEN_SCOPE = f"{CLIENT_ID}/.default openid profile offline_access"
USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36 Edg/149.0.0.0"
)
SEC_CH_UA = '"Chromium";v="149", "Microsoft Edge";v="149", "Not_A Brand";v="99"'
ESTS_COOKIE_NAMES = ("ESTSAUTH", "ESTSAUTHPERSISTENT", "ESTSAUTHLIGHT")
VERIFY_FEATURE_FLAGS = (
    "tff,cpfaudit,enslfmg,fwdIam,pKoe,drmm,myAccSi,saap,mregph,mysigninsfido,"
    "mysigninsauthappnotification,mysigninsauthappotp,migaam,mrp,hoaref,mregextauth,"
    "mreghwoath,mregsq,premr,cepcr,ebtta,otebvpf,mysigninssetdefault,gcu,msieme,"
    "msiemedel,mdelsq,mdelhwoath,msidelauthapp,mdelph,msidelfido,msrappp,msdappp,"
    "aamp,fwdPhIam,fido2fs,psi2fs,sve,gprp,ctumaru,dhwo,legacyHwOATH,epowe,asnmfc,"
    "ppre,sspuispid,mahfc,pkrce,miseclientid,fnmosia,essvc,etmosvc,enmosia,enmosiv,"
    "enmosid,enmosisd,enmosidht,enmosiima,enmopr,asnmtabr,onmfrc,eaieci,enlnb,"
    "esiastnb,ersiemfa,duc,stffrf,svfae,gcufa,gprpfa,umarufnc,mfarae,gefmassv"
)


class PasskeyError(Exception):
    pass


class PasskeyValidationError(PasskeyError):
    pass


class PasskeySecurityError(PasskeyError):
    pass


class PasskeyProtocolError(PasskeyError):
    pass


@dataclass(frozen=True)
class TokenBundle:
    access_token: str
    refresh_token: str | None
    tenant_id: str | None
    user_principal_name: str | None


@dataclass(frozen=True)
class SessionAuthorization:
    session_ctx_v2: str
    require_ngc_mfa: bool


@dataclass(frozen=True)
class CreationRequest:
    canary: str
    server_challenge: str
    post_back_url: str | None
    provision_url: str | None
    user_id: str
    exclude_credentials_json: str | None


@dataclass(frozen=True)
class AttestationPayload:
    credential_id_b64url: str
    client_data_json_b64url: str
    attestation_object_b64url: str
    extension_results_b64url: str
    user_handle: str
    rp_id: str = RP_ID


@dataclass(frozen=True)
class KeyVaultKeyMaterial:
    key_name: str
    key_id: str
    public_key_x: bytes
    public_key_y: bytes


def validate_credential_algorithm(credential: dict[str, object]) -> None:
    if credential.get("signatureAlgorithm", "ES256") != "ES256":
        raise PasskeyValidationError("Unsupported signatureAlgorithm. Python supports only ES256.")


SYNTHETIC_FLAGS_WARNING = (
    "Research automation only: not a FIDO-certified authenticator. "
    "These flows do not perform authenticator user presence or verification; "
    "any UP/UV flags are synthetic. Tenant policy may reject them."
)


def warn_synthetic_flags(*, user_present: bool, user_verified: bool, stacklevel: int = 2) -> None:
    if user_present or user_verified:
        flags = "/".join(name for name, enabled in (("UP", user_present), ("UV", user_verified)) if enabled)
        warnings.warn(f"{SYNTHETIC_FLAGS_WARNING} (sending {flags})", UserWarning, stacklevel=stacklevel)


def authenticator_flags(*, user_present: bool, user_verified: bool, attested: bool = False, warn: bool = True) -> bytes:
    if warn:
        warn_synthetic_flags(user_present=user_present, user_verified=user_verified, stacklevel=3)
    return bytes([(0x01 if user_present else 0) | (0x04 if user_verified else 0) | (0x40 if attested else 0)])


def b64url_encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def b64url_decode(value: str) -> bytes:
    padding = "=" * ((4 - len(value) % 4) % 4)
    return base64.urlsafe_b64decode(value + padding)


def build_form_body(fields: dict[str, object]) -> str:
    filtered = []
    for key, value in fields.items():
        if value is None:
            continue
        string_value = str(value)
        if string_value == "":
            filtered.append((key, string_value))
            continue
        filtered.append((key, string_value))
    return urlencode(filtered)


def generate_pkce_pair() -> tuple[str, str]:
    verifier = b64url_encode(secrets.token_bytes(32))
    challenge = b64url_encode(hashlib.sha256(verifier.encode("ascii")).digest())
    return verifier, challenge


def parse_ests_config(content: str) -> dict[str, object] | None:
    match = re.search(r"\$Config=(\{.*?\});", content, flags=re.DOTALL)
    if not match:
        return None
    return json.loads(match.group(1))


def extract_hidden_form(content: str) -> tuple[str | None, OrderedDict[str, str]]:
    action_match = re.search(r'action="([^"]+)"', content)
    action = action_match.group(1) if action_match else None
    payload: OrderedDict[str, str] = OrderedDict()
    for field in re.finditer(r'<input[^>]+name="([^"]+)"[^>]+value="([^"]*)"', content):
        payload[field.group(1)] = html.unescape(field.group(2))
    return action, payload


def resolve_absolute_url(base_url: str, location: str) -> str:
    if re.match(r"^https?://", location):
        return location
    return urljoin(base_url, location)


def extract_data_content(content: str, element_id: str) -> str | None:
    match = re.search(
        rf'<div\s+id="{re.escape(element_id)}"\s+data-content="([^"]*)"',
        content,
        flags=re.IGNORECASE,
    )
    if not match:
        return None
    return html.unescape(match.group(1))


def sanitize_upn_prefix(user_principal_name: str) -> str:
    prefix = user_principal_name.split("@", 1)[0]
    sanitized = re.sub(r"[^0-9A-Za-z-]", "", prefix)
    return sanitized or "user"


def _coerce_non_empty_string(value: object) -> str | None:
    if isinstance(value, str):
        trimmed = value.strip()
        if trimmed:
            return trimmed
    return None


def _extract_ests_cookie_from_mapping(mapping: dict[object, object]) -> tuple[str | None, str | None]:
    name = _coerce_non_empty_string(mapping.get("name"))
    value = _coerce_non_empty_string(mapping.get("value"))
    if not name or not value:
        return None, None

    normalized_name = name.upper()
    if normalized_name not in ESTS_COOKIE_NAMES:
        return None, None

    return normalized_name, value


def _extract_ests_cookie_from_collection(items: list[object] | tuple[object, ...]) -> str | None:
    candidates: dict[str, str] = {}

    for item in items:
        if isinstance(item, dict):
            cookie_name, cookie_value = _extract_ests_cookie_from_mapping(item)
            if cookie_name and cookie_value:
                candidates[cookie_name] = cookie_value
                continue

        nested_cookie = extract_ests_auth_cookie_value(item)
        if nested_cookie and "ESTSAUTH" not in candidates:
            candidates["ESTSAUTH"] = nested_cookie

    for cookie_name in ESTS_COOKIE_NAMES:
        if cookie_name in candidates:
            return candidates[cookie_name]

    return None


def _extract_ests_cookie_from_header(cookie_header: str) -> str | None:
    for cookie_name in ESTS_COOKIE_NAMES:
        match = re.search(rf"(?:^|;\s*){cookie_name}=([^;]+)", cookie_header, flags=re.IGNORECASE)
        if match:
            value = match.group(1).strip()
            if value:
                return value
    return None


def extract_ests_auth_cookie_value(cookie_source: object) -> str | None:
    if cookie_source is None:
        return None

    if isinstance(cookie_source, bytes):
        cookie_source = cookie_source.decode("utf-8", errors="ignore")

    if isinstance(cookie_source, dict):
        for key in ("estsAuth", "estsAuthCookie", "ESTSAUTH"):
            direct_value = _coerce_non_empty_string(cookie_source.get(key))
            if direct_value:
                return direct_value

        for key in ("cookies", "cookieExport", "cookieJson", "cookieData", "browserCookies", "tokens", "items"):
            if key in cookie_source:
                nested_value = extract_ests_auth_cookie_value(cookie_source.get(key))
                if nested_value:
                    return nested_value

        _, cookie_value = _extract_ests_cookie_from_mapping(cookie_source)
        return cookie_value

    if isinstance(cookie_source, (list, tuple)):
        return _extract_ests_cookie_from_collection(cookie_source)

    if isinstance(cookie_source, str):
        text = cookie_source.strip()
        if not text:
            return None

        if text[0] in "[{\"":
            try:
                parsed = json.loads(text)
            except json.JSONDecodeError:
                parsed = None
            if parsed is not None:
                nested_value = extract_ests_auth_cookie_value(parsed)
                if nested_value:
                    return nested_value

        header_value = _extract_ests_cookie_from_header(text)
        if header_value:
            return header_value

        return text

    return None


def build_display_name() -> str:
    return f"pk{secrets.randbelow(9000) + 1000}"


def build_key_name(user_principal_name: str) -> str:
    prefix = sanitize_upn_prefix(user_principal_name)[:12] or "user"
    suffix = f"{secrets.randbelow(900000) + 100000}"
    return f"pk-{prefix}-{suffix}"


def normalize_user_agent(value: object | None) -> str:
    if isinstance(value, str):
        normalized = value.replace("\x00", "").replace("\r", " ").replace("\n", " ").strip()
        if normalized:
            return normalized
    return USER_AGENT


def normalize_redirect_uri(value: object | None) -> str:
    if isinstance(value, str):
        normalized = value.replace("\x00", "").replace("\r", " ").replace("\n", " ").strip()
        if normalized:
            parsed = urlparse(normalized)
            if parsed.scheme not in {"http", "https"} or not parsed.netloc:
                raise PasskeyValidationError(
                    f"The redirectUri value '{normalized}' is not a valid absolute http/https URI."
                )
            if parsed.query or parsed.fragment:
                raise PasskeyValidationError(
                    f"The redirectUri value '{normalized}' must not include a query string or fragment."
                )
            return normalized
    return REDIRECT_URI


def configure_requests_session(session, user_agent: object | None):
    session.headers["User-Agent"] = normalize_user_agent(user_agent)
    return session


def add_browser_headers(headers: dict[str, str], fetch_site: str = "same-origin") -> dict[str, str]:
    headers.setdefault("User-Agent", USER_AGENT)
    headers.setdefault("Accept", "*/*")
    headers.setdefault("Accept-Language", "en-US")
    headers.setdefault("sec-ch-ua", SEC_CH_UA)
    headers.setdefault("sec-ch-ua-mobile", "?0")
    headers.setdefault("sec-ch-ua-platform", '"Windows"')
    headers.setdefault("Sec-Fetch-Dest", "empty")
    headers.setdefault("Sec-Fetch-Mode", "cors")
    headers.setdefault("Sec-Fetch-Site", fetch_site)
    return headers


def build_spa_headers(redirect_uri: str = REDIRECT_URI) -> dict[str, str]:
    redirect_uri = normalize_redirect_uri(redirect_uri)
    return {
        "Origin": redirect_uri,
        "Referer": f"{redirect_uri}/",
        "Sec-Fetch-Mode": "cors",
        "Sec-Fetch-Site": "cross-site",
        "Sec-Fetch-Dest": "empty",
    }


def build_session_headers(
    access_token: str,
    client_session_id: str,
    *,
    session_ctx_v2: str | None = None,
    redirect_uri: str = REDIRECT_URI,
) -> dict[str, str]:
    redirect_uri = normalize_redirect_uri(redirect_uri)
    headers = {
        "Authorization": f"Bearer {access_token}",
        "Origin": redirect_uri,
        "Referer": f"{redirect_uri}/security-info",
        "AjaxRequest": "true",
        "x-ms-mysignins-region": "westus2",
        "x-ms-client-session-id": client_session_id,
    }
    if session_ctx_v2:
        headers["SessionCtxV2"] = session_ctx_v2
    return headers


def decode_jwt_payload(token: str) -> dict[str, object]:
    parts = token.split(".")
    if len(parts) < 2:
        raise PasskeyProtocolError("Token did not contain a JWT payload.")
    return json.loads(b64url_decode(parts[1]).decode("utf-8"))


def extract_user_principal_name(claims: dict[str, object]) -> str | None:
    for key in ("upn", "preferred_username", "unique_name"):
        value = claims.get(key)
        if isinstance(value, str) and value:
            return value
    return None


def quoted(value: str) -> str:
    return quote(value, safe="")


def new_state() -> str:
    return str(uuid.uuid4())
