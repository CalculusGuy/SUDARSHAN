# engine/engine.py
"""
SUDARSHAN DAST Engine v3.5
Differential validation with baseline + control per rule, now scored by
utils/diff_analyzer.DiffAnalyzer instead of hardcoded confidence strings.
Also tests real discovered URL parameters, not just the rule file's guessed names.
"""
import requests
import urllib3
import time
from urllib.parse import urljoin, urlparse, urlencode, parse_qs

from utils.diff_analyzer import DiffAnalyzer, ResponsePair

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

USER_AGENT = "SUDARSHAN-DAST/3.5 (+authorized-testing)"
DEFAULT_HEADERS = {"User-Agent": USER_AGENT}


def _fetch(url, params=None, data=None, method="GET", headers=None,
           timeout=8, allow_redirects=True):
    try:
        h = dict(DEFAULT_HEADERS)
        if headers:
            h.update(headers)
        if method.upper() == "POST":
            return requests.post(url, data=data, headers=h, timeout=timeout,
                                 verify=False, allow_redirects=allow_redirects)
        return requests.get(url, params=params, headers=h, timeout=timeout,
                            verify=False, allow_redirects=allow_redirects)
    except Exception:
        return None


def _inject_param(url, parameter, payload):
    parsed = urlparse(url)
    qs = parse_qs(parsed.query, keep_blank_values=True)
    qs[parameter] = [payload]
    new_query = urlencode(qs, doseq=True)
    return parsed._replace(query=new_query).geturl()


def _get_baseline(url, parameter, method="GET", action=None, inputs=None, timeout=8):
    if method.upper() == "POST":
        data = {inp.get("name") if isinstance(inp, dict) else inp: "test123"
                for inp in (inputs or [])}
        return _fetch(action or url, data=data, method="POST", timeout=timeout)
    return _fetch(url, timeout=timeout)


def _get_control(url, parameter, control_payload, method="GET",
                 action=None, inputs=None, timeout=8):
    if method.upper() == "POST":
        data = {inp.get("name") if isinstance(inp, dict) else inp: "test123"
                for inp in (inputs or [])}
        data[parameter] = control_payload
        return _fetch(action or url, data=data, method="POST", timeout=timeout)
    return _fetch(_inject_param(url, parameter, control_payload), timeout=timeout)


def _in_response(response, indicator):
    if response is None:
        return False
    try:
        return indicator.lower() in (response.text or "").lower()
    except Exception:
        return False


def _unescaped_reflection(response, payload):
    """True if a dangerous token from payload appears unescaped in response."""
    if response is None:
        return False
    body = response.text or ""
    tokens = ["<script>", "onerror=", "onload=", "javascript:", "<svg", "<img"]
    for token in tokens:
        if token in payload.lower() and token in body.lower():
            encoded = (token.replace("<", "&lt;").replace(">", "&gt;")
                            .replace('"', "&quot;"))
            if encoded not in body.lower():
                return True
    return False


def _bool_diff(r1, r2, threshold=20):
    if r1 is None or r2 is None:
        return False
    if r1.status_code != r2.status_code:
        return True
    return abs(len(r1.text or "") - len(r2.text or "")) > threshold


# ══════════════════════════════════════════════════════════════════════
# DIFFERENTIAL CONFIDENCE SCORING (DiffAnalyzer integration)
# ══════════════════════════════════════════════════════════════════════

def _build_response_pair(baseline, attack):
    """Build a diff_analyzer.ResponsePair from two requests.Response objects.
    Returns None if either response is missing (e.g. a request errored out),
    since there's nothing to diff in that case."""
    if baseline is None or attack is None:
        return None
    return ResponsePair(
        baseline_status=baseline.status_code,
        attack_status=attack.status_code,
        baseline_body=baseline.text or "",
        attack_body=attack.text or "",
        baseline_headers=dict(baseline.headers),
        attack_headers=dict(attack.headers),
        baseline_time=baseline.elapsed.total_seconds() if baseline.elapsed else 0.0,
        attack_time=attack.elapsed.total_seconds() if attack.elapsed else 0.0,
        baseline_size=len(baseline.content) if baseline.content is not None else len(baseline.text or ""),
        attack_size=len(attack.content) if attack.content is not None else len(attack.text or ""),
    )


def _diff_confidence(baseline, attack, fallback=50):
    """Return (confidence: int 0-100, reasoning: str) via DiffAnalyzer.
    Falls back to a flat score when a real pair can't be built, so a missing
    baseline/attack response never crashes a rule's validation."""
    pair = _build_response_pair(baseline, attack)
    if pair is None:
        return fallback, "insufficient data for differential analysis"
    result = DiffAnalyzer.analyze(pair)
    return int(result["confidence"]), result["reasoning"]


def _validate(rule, url, parameter, payload, response,
              baseline, control, method="GET", action=None,
              inputs=None, timeout=8):
    """Return (confirmed: bool, confidence: int 0-100, reason: str)"""
    validation = rule.get("validation", {})
    detection = rule.get("detection", {})
    indicators = detection.get("response_indicators", [])
    rule_id = rule.get("rule_id", "")

    # ---- XSS: unescaped reflection ----
    if rule_id == "DAST-002":
        if _unescaped_reflection(response, payload):
            for tok in ["<script>", "onerror=", "onload=", "javascript:"]:
                if tok in payload.lower() and not _in_response(baseline, tok):
                    conf, reasoning = _diff_confidence(baseline, response, fallback=80)
                    # A confirmed unescaped reflection is a strong signal on its own —
                    # never let the differential score pull it below a floor.
                    conf = max(conf, 70)
                    return True, conf, f"unescaped reflection of {tok!r} — {reasoning}"
        return False, 10, "no unescaped reflection"

    # ---- SQLi / XPath / NoSQL / LDAP: boolean diff ----
    if rule_id in ("DAST-001", "DAST-012", "DAST-014", "DAST-011"):
        diff = validation.get("differential_check", {})
        true_p = diff.get("true_payload")
        false_p = diff.get("false_payload")

        if true_p and false_p:
            if method.upper() == "POST":
                base_data = {inp.get("name") if isinstance(inp, dict) else inp: "test123"
                             for inp in (inputs or [])}
                dt = dict(base_data); dt[parameter] = true_p
                df = dict(base_data); df[parameter] = false_p
                r_t = _fetch(action or url, data=dt, method="POST", timeout=timeout)
                r_f = _fetch(action or url, data=df, method="POST", timeout=timeout)
            else:
                r_t = _fetch(_inject_param(url, parameter, true_p), timeout=timeout)
                r_f = _fetch(_inject_param(url, parameter, false_p), timeout=timeout)
            if _bool_diff(r_t, r_f):
                conf, reasoning = _diff_confidence(r_f, r_t, fallback=85)
                conf = max(conf, 70)
                return True, conf, f"boolean differential ({true_p!r} vs {false_p!r}) — {reasoning}"

        if rule_id == "DAST-001":
            t1 = f"{payload} AND '1'='1" if "'" in payload else "' AND '1'='1"
            t2 = f"{payload} AND '1'='2" if "'" in payload else "' AND '1'='2"
            if method.upper() == "POST":
                base_data = {inp.get("name") if isinstance(inp, dict) else inp: "test123"
                             for inp in (inputs or [])}
                d1 = dict(base_data); d1[parameter] = t1
                d2 = dict(base_data); d2[parameter] = t2
                r1 = _fetch(action or url, data=d1, method="POST", timeout=timeout)
                r2 = _fetch(action or url, data=d2, method="POST", timeout=timeout)
            else:
                r1 = _fetch(_inject_param(url, parameter, t1), timeout=timeout)
                r2 = _fetch(_inject_param(url, parameter, t2), timeout=timeout)
            if _bool_diff(r1, r2):
                conf, reasoning = _diff_confidence(r2, r1, fallback=85)
                conf = max(conf, 70)
                return True, conf, f"SQLi boolean differential (1=1 vs 1=2) — {reasoning}"

        for ind in indicators:
            if (_in_response(response, ind)
                    and not _in_response(baseline, ind)
                    and not _in_response(control, ind)):
                conf, reasoning = _diff_confidence(baseline, response, fallback=55)
                return True, conf, f"indicator {ind!r} unique to payload — {reasoning}"
        return False, 10, "no differential evidence"

    # ---- CMDi: unique marker echo ----
    if rule_id == "DAST-005":
        marker = "SSTICMDTEST_" + rule_id.replace("-", "")
        probe = f"; echo {marker}"
        if method.upper() == "POST":
            base_data = {inp.get("name") if isinstance(inp, dict) else inp: "test123"
                         for inp in (inputs or [])}
            d = dict(base_data); d[parameter] = f"127.0.0.1{probe}"
            r = _fetch(action or url, data=d, method="POST", timeout=timeout)
        else:
            r = _fetch(_inject_param(url, parameter, f"127.0.0.1{probe}"), timeout=timeout)
        if r and marker in (r.text or ""):
            if marker not in (baseline.text or "") and marker not in (control.text or ""):
                conf, reasoning = _diff_confidence(baseline, r, fallback=90)
                conf = max(conf, 75)
                return True, conf, f"unique marker {marker!r} echoed — {reasoning}"
        return False, 10, "no marker echo"

    # ---- SSTI: math differential ----
    if rule_id == "DAST-016":
        if method.upper() == "POST":
            base_data = {inp.get("name") if isinstance(inp, dict) else inp: "test123"
                         for inp in (inputs or [])}
            dn = dict(base_data); dn[parameter] = "{{7*7}}"
            ds = dict(base_data); ds[parameter] = "{{7*'7'}}"
            rn = _fetch(action or url, data=dn, method="POST", timeout=timeout)
            rs = _fetch(action or url, data=ds, method="POST", timeout=timeout)
        else:
            rn = _fetch(_inject_param(url, parameter, "{{7*7}}"), timeout=timeout)
            rs = _fetch(_inject_param(url, parameter, "{{7*'7'}}"), timeout=timeout)
        if rn and rs and "49" in (rn.text or "") and "7777777" in (rs.text or ""):
            if "49" not in (baseline.text or ""):
                conf, reasoning = _diff_confidence(baseline, rn, fallback=90)
                conf = max(conf, 80)
                return True, conf, f"SSTI math differential (49 + 7777777) — {reasoning}"
        return False, 10, "no SSTI differential"

    # ---- CORS ----
    if rule_id == "DAST-018":
        if response is None:
            return False, 0, "no response"
        acao = response.headers.get("Access-Control-Allow-Origin", "")
        if acao and ("evil.com" in acao or "attacker.com" in acao):
            return True, 90, f"ACAO reflects attacker origin: {acao}"
        return False, 10, "CORS not misconfigured"

    # ---- Open Redirect ----
    if rule_id == "DAST-009":
        if response is None:
            return False, 0, "no response"
        loc = response.headers.get("Location", "")
        if any(x in loc for x in ("evil.com", "attacker.com")):
            return True, 90, f"redirect Location: {loc}"
        return False, 10, "no open redirect"

    # ---- IDOR: differential across IDs ----
    if rule_id == "DAST-010":
        if method.upper() != "GET":
            return False, 0, "IDOR only tested on GET"
        r_a = _fetch(_inject_param(url, parameter, "1"), timeout=timeout)
        r_b = _fetch(_inject_param(url, parameter, "2"), timeout=timeout)
        r_c = _fetch(_inject_param(url, parameter, "99999"), timeout=timeout)
        if r_a and r_b and r_c:
            hashes = {hash((r.status_code, len(r.text or ""))) for r in (r_a, r_b, r_c)}
            if len(hashes) >= 2 and r_c.status_code == 200:
                conf, reasoning = _diff_confidence(r_a, r_c, fallback=65)
                return True, conf, f"responses differ across object IDs — {reasoning}"
        return False, 10, "no IDOR differential"

    # ---- Generic fallback: indicator unique to payload ----
    for ind in indicators:
        if (_in_response(response, ind)
                and not _in_response(baseline, ind)
                and not _in_response(control, ind)):
            conf, reasoning = _diff_confidence(baseline, response, fallback=55)
            return True, conf, f"indicator {ind!r} unique to payload — {reasoning}"
    return False, 10, "no confirmation"


# ══════════════════════════════════════════════════════════════════════
# PUBLIC API
# ══════════════════════════════════════════════════════════════════════

def test_url(url, rules, timeout=8):
    """Test URL against all rules with baseline + control + differential validation.
    Tests both the rule file's guessed parameter names AND any query parameters
    actually present on this URL, so a page like ?term=foo isn't invisible to a
    rule that only guesses 'q'.
    """
    findings = []

    # Discover real parameters already on this URL (e.g. ?term=foo&page=2 -> ['term', 'page'])
    discovered_params = list(parse_qs(urlparse(url).query, keep_blank_values=True).keys())

    for rule in rules:
        rule_id = rule.get("rule_id", "")
        for vector in rule.get("attack_vectors", []):
            if vector.get("method", "GET").upper() != "GET":
                continue

            guessed_param = vector.get("parameter", "id")
            # Test the rule's guessed name, plus every real param on this URL —
            # deduped, guessed name first so existing behavior/ordering is unchanged.
            params_to_test = [guessed_param] + [p for p in discovered_params if p != guessed_param]

            control_payload = rule.get("validation", {}).get(
                "control_payload_template", f"ZZZCTRL_{rule_id}_ZZZ"
            )

            for parameter in params_to_test:
                baseline = _get_baseline(url, parameter, timeout=timeout)
                control = _get_control(url, parameter, control_payload, timeout=timeout)
                if baseline is None:
                    continue

                found_for_this_param = False
                for payload in vector.get("payloads", []):
                    attack_url = _inject_param(url, parameter, payload)
                    response = _fetch(attack_url, timeout=timeout)
                    if response is None:
                        continue

                    confirmed, confidence, reason = _validate(
                        rule, url, parameter, payload, response,
                        baseline, control, timeout=timeout
                    )
                    if confirmed:
                        source = "discovered" if parameter != guessed_param else "guessed"
                        findings.append({
                            "rule": rule.get("name", "Unknown"),
                            "rule_id": rule_id,
                            "severity": rule.get("severity", "Medium"),
                            "cwe": rule.get("cwe", "N/A"),
                            "payload": payload,
                            "parameter": parameter,
                            "parameter_source": source,
                            "url": attack_url,
                            "method": "GET",
                            "confirmed": True,
                            "confidence": confidence,
                            "reason": reason,
                            "indicator": reason,
                        })
                        found_for_this_param = True
                        break
                if found_for_this_param:
                    break  # move to next rule once this rule is confirmed on this URL
    return findings


def test_form(form, rules, target_url, timeout=8):
    """Test form against all rules with baseline + control + differential validation."""
    findings = []

    action = form.get("action", target_url)
    method = form.get("method", "get").upper()
    inputs = form.get("inputs", [])

    for rule in rules:
        rule_id = rule.get("rule_id", "")
        for vector in rule.get("attack_vectors", []):
            if vector.get("method", "GET").upper() != method:
                continue
            parameter = vector.get("parameter", "")
            if not parameter:
                continue
            input_names = [inp.get("name") if isinstance(inp, dict) else inp for inp in inputs]
            if parameter not in input_names:
                continue

            control_payload = rule.get("validation", {}).get(
                "control_payload_template", f"ZZZCTRL_{rule_id}_ZZZ"
            )

            baseline = _get_baseline(action, parameter, method=method,
                                     action=action, inputs=inputs, timeout=timeout)
            control = _get_control(action, parameter, control_payload,
                                   method=method, action=action,
                                   inputs=inputs, timeout=timeout)

            for payload in vector.get("payloads", []):
                data = {}
                for inp in inputs:
                    name = inp.get("name") if isinstance(inp, dict) else inp
                    data[name] = payload if name == parameter else "test123"

                if method == "POST":
                    response = _fetch(action, data=data, method="POST", timeout=timeout)
                else:
                    response = _fetch(action, params=data, timeout=timeout)
                if response is None:
                    continue

                confirmed, confidence, reason = _validate(
                    rule, action, parameter, payload, response,
                    baseline, control, method=method,
                    action=action, inputs=inputs, timeout=timeout
                )
                if confirmed:
                    findings.append({
                        "rule": rule.get("name", "Unknown"),
                        "rule_id": rule_id,
                        "severity": rule.get("severity", "Medium"),
                        "cwe": rule.get("cwe", "N/A"),
                        "payload": payload,
                        "parameter": parameter,
                        "url": action,
                        "method": method,
                        "confirmed": True,
                        "confidence": confidence,
                        "reason": reason,
                        "indicator": reason,
                    })
                    break
    return findings


def inject_payload(url, parameter, payload):
    return _inject_param(url, parameter, payload)
