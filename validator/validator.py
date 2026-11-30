# validator/validator.py
"""
FindingValidator — true second-pass confirmation.

The engine (engine.py) already ran its own baseline + control + differential
check and set finding["confirmed"]. For rules where we have an independent
check in validator/checks/, this layer re-fetches the target itself (fresh
HTTP requests, separate logic) and only keeps CONFIRMED if both the engine
and the independent check agree. This is what makes Phase 3 a real false-positive
filter instead of a relabeling step.

For rules with no independent check yet, we fall back to honoring the
engine's own verdict — there's nothing to cross-check against.
"""

from .result import ValidationResult
from .checks import (
    validate_sqli,
    validate_xss,
    validate_ssrf,
    validate_cmdi,
    validate_idor,
    validate_ssti,
)

# rule_id -> independent check function, for rules we can cross-validate today.
# Extend this as more validator/checks/*.py functions are written.
INDEPENDENT_CHECKS = {
    "DAST-001": validate_sqli,
    "DAST-002": validate_xss,
    "DAST-003": validate_ssrf,
    "DAST-005": validate_cmdi,
    "DAST-010": validate_idor,
    "DAST-016": validate_ssti,
}


class FindingValidator:
    def __init__(self, timeout: int = 10, verify: bool = False):
        self.timeout = timeout
        self.verify = verify

    def validate(self, finding: dict) -> ValidationResult:
        engine_confirmed = finding.get("confirmed", False)
        engine_confidence = finding.get("confidence", "medium")
        engine_reason = finding.get("reason") or finding.get("indicator") or ""
        rule_id = finding.get("rule_id", "")
        vuln = finding.get("vulnerability", finding.get("rule", "Unknown"))

        # Map engine's confidence string -> integer, used when no independent check exists
        if isinstance(engine_confidence, str):
            conf_map = {"high": 90, "medium": 65, "low": 30}
            engine_conf_int = conf_map.get(engine_confidence, 50)
        else:
            engine_conf_int = int(engine_confidence) if engine_confidence else 50

        # If the engine didn't confirm it, there's nothing worth independently
        # re-checking — pass through as UNVERIFIED.
        if not engine_confirmed:
            return ValidationResult(
                status="UNVERIFIED",
                confidence=engine_conf_int if engine_conf_int < 50 else 30,
                vulnerability=vuln,
                url=finding.get("url", ""),
                parameter=finding.get("parameter", ""),
                evidence=(
                    [f"Engine did not confirm: {engine_reason}"]
                    if engine_reason else ["Not confirmed by engine differential"]
                ),
            )

        check_fn = INDEPENDENT_CHECKS.get(rule_id)

        # No independent check available for this rule yet — fall back to
        # trusting the engine's own verdict (same as before).
        if check_fn is None:
            return ValidationResult(
                status="CONFIRMED",
                confidence=engine_conf_int,
                vulnerability=vuln,
                url=finding.get("url", ""),
                parameter=finding.get("parameter", ""),
                evidence=(
                    [f"Engine differential: {engine_reason}"]
                    if engine_reason else ["Engine differential confirmed"]
                ),
                poc_command=f"curl -k '{finding.get('url', '')}'",
            )

        # Independent check available — run it and require agreement.
        try:
            check_result = check_fn(finding, timeout=self.timeout, verify=self.verify)
        except Exception as e:
            # Independent check errored out (network issue, etc.) — don't silently
            # trust the engine alone; surface it as unverified so a human looks.
            return ValidationResult(
                status="UNVERIFIED",
                confidence=engine_conf_int // 2,
                vulnerability=vuln,
                url=finding.get("url", ""),
                parameter=finding.get("parameter", ""),
                evidence=[
                    f"Engine differential: {engine_reason}" if engine_reason else "Engine confirmed",
                    f"Independent re-check errored: {str(e)[:150]}",
                ],
            )

        combined_evidence = (
            [f"Engine differential: {engine_reason}"] if engine_reason else ["Engine confirmed"]
        ) + list(check_result.evidence)

        if check_result.is_confirmed():
            # Both layers agree — this is the strongest signal SUDARSHAN can give.
            # Average the two confidences, weighted toward the independent check
            # since it's the one actually re-proving it with a fresh request.
            final_confidence = round((engine_conf_int * 0.4) + (check_result.confidence * 0.6))
            return ValidationResult(
                status="CONFIRMED",
                confidence=final_confidence,
                vulnerability=vuln,
                url=finding.get("url", ""),
                parameter=finding.get("parameter", ""),
                evidence=combined_evidence,
                poc_command=check_result.poc_command or f"curl -k '{finding.get('url', '')}'",
                poc_response=check_result.poc_response,
            )

        # Engine said confirmed, independent re-check disagreed — this is exactly
        # the case that catches false positives. Downgrade, don't discard: keep
        # it visible in the report as UNVERIFIED with both sides' reasoning,
        # rather than silently dropping a finding a human might want to review.
        combined_evidence.append(
            "Independent re-check could NOT reproduce this finding — downgraded"
        )
        return ValidationResult(
            status="UNVERIFIED",
            confidence=min(engine_conf_int, check_result.confidence),
            vulnerability=vuln,
            url=finding.get("url", ""),
            parameter=finding.get("parameter", ""),
            evidence=combined_evidence,
        )

    def validate_all(self, findings: list) -> list:
        return [self.validate(f) for f in findings]
