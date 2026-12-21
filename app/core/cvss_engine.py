"""Official FIRST CVSS 3.1, CVSS 4.0, and legacy CVSS 2.0 calculation engine.

Backed by the Red Hat Product Security `cvss` library, which implements the official
FIRST CVSS v3.1 equations and CVSS v4.0 MacroVector lookup + interpolation specification.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from cvss import CVSS2, CVSS3, CVSS4
from cvss.exceptions import CVSSError

from app.core.schemas import SeverityLevel


def score_to_severity(score: float | None) -> SeverityLevel:
    if score is None:
        return "UNKNOWN"
    if score == 0.0:
        return "NONE"
    if score < 4.0:
        return "LOW"
    if score < 7.0:
        return "MEDIUM"
    if score < 9.0:
        return "HIGH"
    return "CRITICAL"


CVSS31_METRICS: dict[str, dict[str, Any]] = {
    "AV": {
        "name": "Attack Vector",
        "group": "Base",
        "description": "Context by which vulnerability exploitation is possible.",
        "options": {
            "N": ("Network", "Remotely exploitable across the network stack (e.g., Internet)."),
            "A": ("Adjacent", "Requires access to the same shared physical or logical network."),
            "L": ("Local", "Requires local access or user interaction with a local artifact."),
            "P": ("Physical", "Requires physical access or manipulation of the vulnerable component."),
        },
    },
    "AC": {
        "name": "Attack Complexity",
        "group": "Base",
        "description": "Conditions beyond the attacker's control required to exploit the flaw.",
        "options": {
            "L": ("Low", "No specialized access conditions or extenuating circumstances exist."),
            "H": ("High", "Successful attack depends on conditions beyond the attacker's control."),
        },
    },
    "PR": {
        "name": "Privileges Required",
        "group": "Base",
        "description": "Level of privileges an attacker must possess before exploiting.",
        "options": {
            "N": ("None", "Unauthenticated attacker; no prior privileges required."),
            "L": ("Low", "Requires basic user privileges affecting limited resources."),
            "H": ("High", "Requires significant/administrative privileges over the component."),
        },
    },
    "UI": {
        "name": "User Interaction",
        "group": "Base",
        "description": "Whether a human user other than the attacker must participate.",
        "options": {
            "N": ("None", "System can be exploited without any user interaction."),
            "R": ("Required", "Requires a user to take an action before exploitation succeeds."),
        },
    },
    "S": {
        "name": "Scope",
        "group": "Base",
        "description": "Whether exploitation impacts resources beyond its security authority.",
        "options": {
            "U": ("Unchanged", "Impact is confined to the same security authority."),
            "C": ("Changed", "Impact crosses a security scope boundary to another authority."),
        },
    },
    "C": {
        "name": "Confidentiality Impact",
        "group": "Base",
        "description": "Impact on the confidentiality of information resources.",
        "options": {
            "N": ("None", "No loss of confidentiality within the impacted component."),
            "L": ("Low", "Some restricted information is exposed without full control."),
            "H": ("High", "Total loss of confidentiality; all or critical data exposed."),
        },
    },
    "I": {
        "name": "Integrity Impact",
        "group": "Base",
        "description": "Impact on trustworthiness and veracity of information.",
        "options": {
            "N": ("None", "No loss of integrity within the impacted component."),
            "L": ("Low", "Modification of some data is possible without full control."),
            "H": ("High", "Total loss of integrity; critical data/system can be modified."),
        },
    },
    "A": {
        "name": "Availability Impact",
        "group": "Base",
        "description": "Impact on availability of the impacted component.",
        "options": {
            "N": ("None", "No impact to availability."),
            "L": ("Low", "Reduced performance or intermittent service interruptions."),
            "H": ("High", "Total loss of availability or sustained denial of service."),
        },
    },
}

CVSS40_METRICS: dict[str, dict[str, Any]] = {
    "AV": {
        "name": "Attack Vector",
        "group": "Base — Exploitability",
        "description": "Context by which vulnerability exploitation is possible.",
        "options": {
            "N": ("Network", "Exploitable over a routed network (Internet)."),
            "A": ("Adjacent", "Requires access to the same shared or adjacent network."),
            "L": ("Local", "Requires local access via OS/shell or local interaction."),
            "P": ("Physical", "Requires physical interaction with the device."),
        },
    },
    "AC": {
        "name": "Attack Complexity",
        "group": "Base — Exploitability",
        "description": "Exploitability-enhancing security controls the attacker must evade.",
        "options": {
            "L": ("Low", "No built-in exploit mitigation techniques must be bypassed."),
            "H": ("High", "Must evade or defeat security mitigations (ASLR, CFI, etc.)."),
        },
    },
    "AT": {
        "name": "Attack Requirements",
        "group": "Base — Exploitability",
        "description": "Prerequisite deployment or execution conditions beyond attacker control.",
        "options": {
            "N": ("None", "No special deployment condition or race timing is required."),
            "P": ("Present", "Specific config, race condition, or deployment state required."),
        },
    },
    "PR": {
        "name": "Privileges Required",
        "group": "Base — Exploitability",
        "description": "Level of privileges an attacker must possess before exploiting.",
        "options": {
            "N": ("None", "No authentication or privileges required."),
            "L": ("Low", "Basic non-privileged user access required."),
            "H": ("High", "Administrative or elevated privileges required."),
        },
    },
    "UI": {
        "name": "User Interaction",
        "group": "Base — Exploitability",
        "description": "Requirement for a separate user to participate in exploitation.",
        "options": {
            "N": ("None", "Exploitable without any user action."),
            "P": ("Passive", "Involuntary user action such as visiting a page or viewing data."),
            "A": ("Active", "Specific conscious user action such as bypassing a warning."),
        },
    },
    "VC": {
        "name": "Vulnerable System Confidentiality",
        "group": "Base — Vulnerable System Impact",
        "description": "Confidentiality loss on the directly vulnerable system.",
        "options": {
            "H": ("High", "Total loss of confidentiality on vulnerable system."),
            "L": ("Low", "Partial or constrained disclosure on vulnerable system."),
            "N": ("None", "No confidentiality loss on vulnerable system."),
        },
    },
    "VI": {
        "name": "Vulnerable System Integrity",
        "group": "Base — Vulnerable System Impact",
        "description": "Integrity loss on the directly vulnerable system.",
        "options": {
            "H": ("High", "Total loss of integrity on vulnerable system."),
            "L": ("Low", "Limited modification of data on vulnerable system."),
            "N": ("None", "No integrity loss on vulnerable system."),
        },
    },
    "VA": {
        "name": "Vulnerable System Availability",
        "group": "Base — Vulnerable System Impact",
        "description": "Availability loss on the directly vulnerable system.",
        "options": {
            "H": ("High", "Total loss of availability on vulnerable system."),
            "L": ("Low", "Reduced performance or intermittent outage."),
            "N": ("None", "No availability loss on vulnerable system."),
        },
    },
    "SC": {
        "name": "Subsequent System Confidentiality",
        "group": "Base — Subsequent System Impact",
        "description": "Confidentiality loss on downstream/subsequent systems.",
        "options": {
            "H": ("High", "Total confidentiality loss on subsequent system(s)."),
            "L": ("Low", "Partial disclosure on subsequent system(s)."),
            "N": ("None", "No confidentiality impact beyond vulnerable system."),
        },
    },
    "SI": {
        "name": "Subsequent System Integrity",
        "group": "Base — Subsequent System Impact",
        "description": "Integrity loss on downstream/subsequent systems.",
        "options": {
            "H": ("High", "Total integrity loss on subsequent system(s)."),
            "L": ("Low", "Limited modification on subsequent system(s)."),
            "N": ("None", "No integrity impact beyond vulnerable system."),
        },
    },
    "SA": {
        "name": "Subsequent System Availability",
        "group": "Base — Subsequent System Impact",
        "description": "Availability loss on downstream/subsequent systems.",
        "options": {
            "H": ("High", "Total availability loss on subsequent system(s)."),
            "L": ("Low", "Reduced availability on subsequent system(s)."),
            "N": ("None", "No availability impact beyond vulnerable system."),
        },
    },
    "E": {
        "name": "Exploit Maturity",
        "group": "Threat",
        "description": "Likelihood of exploitation based on current threat intelligence.",
        "options": {
            "X": ("Not Defined", "Worst-case assumption used in scoring."),
            "A": ("Attacked", "Actively exploited in the wild or automated attacks exist."),
            "P": ("POC", "Proof-of-concept exploit code is publicly available."),
            "U": ("Unreported", "No reported exploitation or PoC exists."),
        },
    },
    "CR": {
        "name": "Confidentiality Requirement",
        "group": "Environmental — Security Requirements",
        "description": "Asset confidentiality importance within the target environment.",
        "options": {
            "X": ("Not Defined", "Defaults to High impact weighting."),
            "H": ("High", "Confidentiality loss is catastrophic."),
            "M": ("Medium", "Confidentiality loss is serious."),
            "L": ("Low", "Confidentiality loss is limited."),
        },
    },
    "IR": {
        "name": "Integrity Requirement",
        "group": "Environmental — Security Requirements",
        "description": "Asset integrity importance within the target environment.",
        "options": {
            "X": ("Not Defined", "Defaults to High impact weighting."),
            "H": ("High", "Integrity loss is catastrophic."),
            "M": ("Medium", "Integrity loss is serious."),
            "L": ("Low", "Integrity loss is limited."),
        },
    },
    "AR": {
        "name": "Availability Requirement",
        "group": "Environmental — Security Requirements",
        "description": "Asset availability importance within the target environment.",
        "options": {
            "X": ("Not Defined", "Defaults to High impact weighting."),
            "H": ("High", "Availability loss is catastrophic."),
            "M": ("Medium", "Availability loss is serious."),
            "L": ("Low", "Availability loss is limited."),
        },
    },
}

DEFAULT_CVSS31_VALUES: dict[str, str] = {
    "AV": "N",
    "AC": "L",
    "PR": "N",
    "UI": "N",
    "S": "U",
    "C": "N",
    "I": "N",
    "A": "N",
}

DEFAULT_CVSS40_VALUES: dict[str, str] = {
    "AV": "N",
    "AC": "L",
    "AT": "N",
    "PR": "N",
    "UI": "N",
    "VC": "N",
    "VI": "N",
    "VA": "N",
    "SC": "N",
    "SI": "N",
    "SA": "N",
    "E": "X",
    "CR": "X",
    "IR": "X",
    "AR": "X",
}


@dataclass
class CVSSResult:
    version: str
    vector_string: str
    base_score: float
    severity: SeverityLevel
    temporal_or_threat_score: float | None = None
    environmental_score: float | None = None
    exploitability_subscore: float | None = None
    impact_subscore: float | None = None
    nomenclature: str | None = None
    macro_vector: str | None = None
    metrics: dict[str, str] = field(default_factory=dict)
    valid: bool = True
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "vector_string": self.vector_string,
            "base_score": self.base_score,
            "severity": self.severity,
            "temporal_or_threat_score": self.temporal_or_threat_score,
            "environmental_score": self.environmental_score,
            "exploitability_subscore": self.exploitability_subscore,
            "impact_subscore": self.impact_subscore,
            "nomenclature": self.nomenclature,
            "macro_vector": self.macro_vector,
            "metrics": self.metrics,
            "valid": self.valid,
            "error": self.error,
        }


def build_cvss31_vector(metrics: dict[str, str]) -> str:
    merged = {**DEFAULT_CVSS31_VALUES, **{k.upper(): v.upper() for k, v in metrics.items()}}
    order = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]
    parts = [f"{k}:{merged[k]}" for k in order]
    return "CVSS:3.1/" + "/".join(parts)


def build_cvss40_vector(metrics: dict[str, str]) -> str:
    merged = {**DEFAULT_CVSS40_VALUES, **{k.upper(): v.upper() for k, v in metrics.items()}}
    base_order = ["AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"]
    optional_order = [
        "E",
        "CR",
        "IR",
        "AR",
        "MAV",
        "MAC",
        "MAT",
        "MPR",
        "MUI",
        "MVC",
        "MVI",
        "MVA",
        "MSC",
        "MSI",
        "MSA",
        "S",
        "AU",
        "R",
        "V",
        "RE",
        "U",
    ]
    parts = [f"{k}:{merged[k]}" for k in base_order]
    for k in optional_order:
        val = merged.get(k)
        if val and val != "X":
            parts.append(f"{k}:{val}")
    return "CVSS:4.0/" + "/".join(parts)


def parse_vector_metrics(vector_string: str) -> tuple[str, dict[str, str]]:
    """Extract CVSS version and metric key/value pairs from a vector string."""
    cleaned = vector_string.strip()
    if cleaned.startswith("CVSS:4.0/"):
        version = "4.0"
        body = cleaned[len("CVSS:4.0/") :]
    elif cleaned.startswith("CVSS:3.1/"):
        version = "3.1"
        body = cleaned[len("CVSS:3.1/") :]
    elif cleaned.startswith("CVSS:3.0/"):
        version = "3.0"
        body = cleaned[len("CVSS:3.0/") :]
    else:
        version = "2.0"
        body = cleaned.strip("()")

    metrics: dict[str, str] = {}
    for token in body.split("/"):
        if ":" not in token:
            continue
        k, v = token.split(":", 1)
        metrics[k.strip().upper()] = v.strip().upper()
    return version, metrics


def calculate_cvss(vector_string: str) -> CVSSResult:
    """Validate and calculate an official CVSS 4.0, 3.1, 3.0, or 2.0 score."""
    raw = (vector_string or "").strip()
    if not raw:
        raise ValueError("CVSS vector string cannot be empty.")

    try:
        if raw.startswith("CVSS:4.0/"):
            obj = CVSS4(raw)
            score = float(obj.base_score)
            severity_raw = str(obj.severity).upper()
            severity = severity_raw if severity_raw in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"} else score_to_severity(score)
            _, metrics = parse_vector_metrics(obj.clean_vector())
            macro = None
            if hasattr(obj, "macro_vector"):
                mv = obj.macro_vector
                macro = str(mv() if callable(mv) else mv)
            nomenclature = None
            if hasattr(obj, "score_nomenclature"):
                nom = obj.score_nomenclature
                nomenclature = str(nom() if callable(nom) else nom)
            return CVSSResult(
                version="4.0",
                vector_string=obj.clean_vector(),
                base_score=score,
                severity=severity,  # type: ignore[arg-type]
                nomenclature=nomenclature,
                macro_vector=macro,
                metrics=metrics,
            )

        if raw.startswith("CVSS:3.1/") or raw.startswith("CVSS:3.0/"):
            ver = "3.1" if raw.startswith("CVSS:3.1/") else "3.0"
            obj = CVSS3(raw)
            scores = obj.scores()
            severities = obj.severities()
            base_score = float(scores[0])
            temporal_score = float(scores[1]) if len(scores) > 1 else None
            env_score = float(scores[2]) if len(scores) > 2 else None
            sev_raw = str(severities[0]).upper()
            severity = sev_raw if sev_raw in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"} else score_to_severity(base_score)
            _, metrics = parse_vector_metrics(obj.clean_vector())
            return CVSSResult(
                version=ver,
                vector_string=obj.clean_vector(),
                base_score=base_score,
                severity=severity,  # type: ignore[arg-type]
                temporal_or_threat_score=temporal_score,
                environmental_score=env_score,
                exploitability_subscore=round(float(obj.esc), 2) if obj.esc is not None else None,
                impact_subscore=round(float(obj.isc), 2) if obj.isc is not None else None,
                metrics=metrics,
            )

        # Legacy CVSS v2.0 fallback
        obj2 = CVSS2(raw)
        scores2 = obj2.scores()
        base2 = float(scores2[0])
        _, metrics2 = parse_vector_metrics(obj2.clean_vector())
        return CVSSResult(
            version="2.0",
            vector_string=obj2.clean_vector(),
            base_score=base2,
            severity=score_to_severity(base2),
            temporal_or_threat_score=float(scores2[1]) if len(scores2) > 1 else None,
            environmental_score=float(scores2[2]) if len(scores2) > 2 else None,
            exploitability_subscore=round(float(obj2.esc), 2) if hasattr(obj2, "esc") and obj2.esc is not None else None,
            impact_subscore=round(float(obj2.isc), 2) if hasattr(obj2, "isc") and obj2.isc is not None else None,
            metrics=metrics2,
        )
    except (CVSSError, KeyError, ValueError, TypeError) as exc:
        raise ValueError(f"Invalid CVSS vector '{raw}': {exc}") from exc


def validate_vector(vector_string: str) -> tuple[bool, str]:
    """Return (is_valid, message) for a CVSS vector string."""
    try:
        res = calculate_cvss(vector_string)
        return True, f"Valid CVSS {res.version} vector — Base Score {res.base_score:.1f} ({res.severity})"
    except ValueError as exc:
        return False, str(exc)


def explain_metric(version: str, metric_key: str, metric_value: str) -> str:
    """Return a concise explanation for a metric value."""
    table = CVSS40_METRICS if version.startswith("4") else CVSS31_METRICS
    info = table.get(metric_key.upper())
    if not info:
        return f"{metric_key}:{metric_value}"
    opt = info["options"].get(metric_value.upper())
    if not opt:
        return f"{info['name']}: {metric_value}"
    label, desc = opt
    return f"{info['name']} = {label} ({metric_value.upper()}): {desc}"
