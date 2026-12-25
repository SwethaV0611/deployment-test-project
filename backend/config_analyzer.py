import yaml

from pathlib import Path


def make_finding(rule_id, severity, status, file,
                 message, recommendation):

    return {
        "rule_id": rule_id,
        "severity": severity,
        "status": status,
        "file": file,
        "message": message,
        "recommendation": recommendation
    }


def analyze_configuration(project_path):

    config_file = Path(project_path) / "docker-compose.yml"

    if not config_file.is_file():

        return "Not evaluated", [], None

    try:

        content = config_file.read_text(
            encoding="utf-8-sig"
        )

        data = yaml.safe_load(content)

    except yaml.YAMLError:

        finding = make_finding(
            "CFG001",
            "High",
            "Failed",
            "docker-compose.yml",
            "Invalid YAML configuration detected.",
            "Correct the YAML syntax and indentation."
        )

        return "Failed", [finding], None

    except (OSError, UnicodeError, RecursionError):

        return "Not evaluated", [], None

    if isinstance(data, dict) and "include" in data:

        return "Not evaluated", [], None

    if isinstance(data, dict):

        services = data.get("services")

    else:

        services = None

    if not isinstance(services, dict) or not services:

        finding = make_finding(
            "CFG002",
            "High",
            "Failed",
            "docker-compose.yml",
            "Invalid or missing services configuration.",
            "Define services using a valid YAML mapping."
        )

        return "Failed", [finding], None

    findings = []

    for service_name, settings in services.items():

        if not isinstance(settings, dict):

            findings.append(

                make_finding(
                    "CFG003",
                    "High",
                    "Failed",
                    "docker-compose.yml",
                    f"Invalid configuration for service {service_name}.",
                    "Correct the service configuration."
                )
            )

    if findings:

        return "Failed", findings, None

    return "Passed", [], services