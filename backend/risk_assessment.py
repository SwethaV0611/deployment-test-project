LAYER_WEIGHTS = {
    "version": 20,
    "configuration": 15,
    "environment": 15,
    "dependency": 25,
    "pipeline": 25
}

SEVERITY_POINTS = {
    "Low": 15,
    "Medium": 40,
    "High": 75,
    "Critical": 100
}

SEVERITY_FLOORS = {
    "Low": 10,
    "Medium": 25,
    "High": 50,
    "Critical": 75
}

STATUS_POINTS = {
    "Passed": 0,
    "Warning": 40,
    "Failed": 75
}


def identify_layer(finding):

    rule_id = str(
        finding.get("rule_id", "")
    ).upper()

    if rule_id.startswith(("VER", "PY")):
        return "version"

    if rule_id.startswith(("CFG", "CONF")):
        return "configuration"

    if rule_id.startswith("ENV"):
        return "environment"

    if rule_id.startswith("DEP"):
        return "dependency"

    if rule_id.startswith("PIPE"):
        return "pipeline"

    filename = str(
        finding.get("file", "")
    ).replace("\\", "/").lower()

    basename = filename.rsplit("/", 1)[-1]

    if ".github/workflows/" in filename:
        return "pipeline"

    if basename == "requirements.txt":
        return "dependency"

    if basename == ".env.example":
        return "environment"

    if basename == "docker-compose.yml":
        return "configuration"

    if basename in ("dockerfile", "pyproject.toml"):
        return "version"

    return "unclassified"


def calculate_risk_level(score):

    if score is None:
        return "Not assessed"

    if score >= 75:
        return "Critical"

    if score >= 50:
        return "High"

    if score >= 25:
        return "Medium"

    return "Low"


def assess_risk(result):

    raw_findings = result.get("findings", [])

    unique_findings = {}

    for finding in raw_findings:

        key = (
            finding.get("rule_id", ""),
            finding.get("file", ""),
            finding.get("message", "")
        )

        unique_findings[key] = finding

    findings = list(unique_findings.values())

    layer_findings = {
        layer: []
        for layer in LAYER_WEIGHTS
    }

    unclassified = []

    for finding in findings:

        layer = identify_layer(finding)

        if layer in layer_findings:

            layer_findings[layer].append(finding)

        else:

            unclassified.append(finding)

    layer_risks = []

    weighted_score = 0

    assessed_layers = 0

    active_layers = set()

    has_failed = result.get("status") == "Failed"

    has_warning = result.get("status") == "Warning"

    severity_floor = 0

    for finding in findings:

        severity = finding.get(
            "severity", "Medium"
        )

        severity_floor = max(

            severity_floor,

            SEVERITY_FLOORS.get(severity, 25)
        )

        if finding.get("status") == "Failed":
            has_failed = True

        if finding.get("status") == "Warning":
            has_warning = True

    for layer, weight in LAYER_WEIGHTS.items():

        status = result.get(
            f"{layer}_status",
            "Not evaluated"
        )

        current_findings = layer_findings[layer]

        if status in STATUS_POINTS:

            assessed_layers += 1

        if status == "Failed":

            has_failed = True
            severity_floor = max(severity_floor, 50)

        if status == "Warning":

            has_warning = True
            severity_floor = max(severity_floor, 25)

        if (
            status not in STATUS_POINTS
            and not current_findings
        ):

            layer_score = None
            contribution = 0

        else:

            finding_score = sum(

                SEVERITY_POINTS.get(
                    finding.get("severity"),
                    40
                )

                for finding in current_findings
            )

            layer_score = min(

                100,

                max(
                    finding_score,
                    STATUS_POINTS.get(status, 0)
                )
            )

            contribution = (
                layer_score * weight / 100
            )

            weighted_score += contribution

            if layer_score > 0:

                active_layers.add(layer)

        layer_risks.append({

            "layer": layer.title(),

            "status": status,

            "weight": weight,

            "score": layer_score,

            "weighted_points": round(
                contribution, 2
            )
        })

    # Cross-layer risk adjustment

    adjustment = 0

    interactions = []

    if {
        "version",
        "dependency"
    }.issubset(active_layers):

        adjustment += 10

        interactions.append(
            "Python version and dependency issues: +10"
        )

    if {
        "configuration",
        "environment"
    }.issubset(active_layers):

        adjustment += 8

        interactions.append(
            "Configuration and environment issues: +8"
        )

    if {
        "dependency",
        "pipeline"
    }.issubset(active_layers):

        adjustment += 7

        interactions.append(
            "Dependency and pipeline issues: +7"
        )

    if has_failed:

        severity_floor = max(severity_floor, 50)

    elif has_warning:

        severity_floor = max(severity_floor, 25)

    coverage = int(

        assessed_layers
        / len(LAYER_WEIGHTS)
        * 100
    )

    if (
        assessed_layers == 0
        and not findings
        and not has_failed
        and not has_warning
    ):

        final_score = None

    else:

        final_score = int(

            round(

                min(

                    100,

                    max(
                        weighted_score + adjustment,
                        severity_floor
                    )
                )
            )
        )

    risk_level = calculate_risk_level(final_score)

    # Deployment decision

    if has_failed or (
        final_score is not None
        and final_score >= 50
    ):

        decision = "BLOCK"

        explanation = (
            "Resolve failed checks or high-risk "
            "findings before deployment."
        )

    elif coverage < 100:

        decision = "REVIEW"

        explanation = (
            "Some validation layers were not evaluated. "
            "Complete the missing checks."
        )

    elif (
        has_warning
        or findings
        or unclassified
        or result.get("status") != "Passed"
    ):

        decision = "REVIEW"

        explanation = (
            "Review the detected findings before deployment."
        )

    else:

        decision = "ALLOW"

        explanation = (
            "All implemented validation layers passed. "
            "Continue with the remaining deployment checks."
        )

    return {

        "risk_score": final_score,

        "risk_level": risk_level,

        "weighted_risk_score": round(
            weighted_score, 2
        ),

        "cross_layer_adjustment": adjustment,

        "severity_floor": severity_floor,

        "analysis_coverage": coverage,

        "deployment_decision": decision,

        "risk_explanation": explanation,

        "layer_risks": layer_risks,

        "risk_interactions": interactions,

        "unclassified_findings": len(unclassified)
    }