# validator/checks/cmdi.py
"""
Command Injection Validator — in-band confirmation via a unique echo marker.
OS-agnostic: `echo` works as an injected command on both Windows and Unix
shells, unlike indicator strings such as 'uid=' or 'root:' which only ever
appear if the injected shell happens to be Unix AND the specific injected
command (e.g. 'id') exists on that OS.
"""

import uuid
import requests
import urllib3
from urllib.parse import urlsplit, urlunsplit, parse_qsl, urlencode
from ..result import ValidationResult

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


def _replace_param(url: str, param: str, value: str) -> str:
    """Replace a query parameter value in a URL."""
    parts = urlsplit(url)
    q = dict(parse_qsl(parts.query, keep_blank_values=True))
    q[param] = value
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(q), parts.fragment))


def validate_cmdi(finding: dict, timeout: int = 10, verify: bool = False) -> ValidationResult:
    """
    Validate Command Injection with a unique marker injected via `echo`,
    which executes identically on Windows (cmd.exe) and Unix shells.
    """
    url = finding.get("url", "")
    parameter = finding.get("parameter", "")

    if not url or not parameter:
        return ValidationResult(
            status="ERROR",
            confidence=0,
            vulnerability="Command Injection",
            url=url,
            parameter=parameter,
            evidence=["URL or parameter missing"],
        )

    marker = "SUDARSHANCMD_" + uuid.uuid4().hex[:10]

    # --- Baseline: benign value, same URL shape ---
    baseline_url = _replace_param(url, parameter, "127.0.0.1")
    try:
        baseline_resp = requests.get(baseline_url, timeout=timeout, verify=verify)
        baseline_text = baseline_resp.text
    except Exception as e:
        baseline_text = f"__ERROR__: {str(e)[:100]}"

    # --- Attack: inject our own OS-agnostic echo marker, ignore the engine's
    # original stored payload (which may use an OS-specific command like 'id') ---
    attack_url = _replace_param(url, parameter, f"127.0.0.1; echo {marker}")
    try:
        payload_resp = requests.get(attack_url, timeout=timeout, verify=verify)
        payload_text = payload_resp.text
    except Exception as e:
        payload_text = f"__ERROR__: {str(e)[:100]}"

    if marker in payload_text and marker not in baseline_text:
        return ValidationResult(
            status="CONFIRMED",
            confidence=90,
            vulnerability="Command Injection",
            url=attack_url,
            parameter=parameter,
            evidence=[f"Unique echo marker {marker!r} reflected in response"],
            poc_command=f"curl '{attack_url}'",
            poc_response=payload_text[:500],
        )

    return ValidationResult(
        status="UNVERIFIED",
        confidence=0,
        vulnerability="Command Injection",
        url=attack_url,
        parameter=parameter,
        evidence=["Echo marker not reflected in response"],
    )
