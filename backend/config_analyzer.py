import yaml
from pathlib import Path


COMPOSE_FILES = [
    "compose.yaml",
    "compose.yml",
    "docker-compose.yaml",
    "docker-compose.yml"
]


def make_finding(
    rule_id,
    severity,
    status,
    file,
    message,
    recommendation
):

    return {
        "rule_id": rule_id,
        "severity": severity,
        "status": status,
        "file": file,
        "message": message,
        "recommendation": recommendation
    }


def analyze_configuration(project_path):

    project_path = Path(project_path)

    available_files = [
        project_path / filename
        for filename in COMPOSE_FILES
        if (project_path / filename).is_file()
    ]

    # Avoid guessing which Compose file is used

    if len(available_files) != 1:

        return "Not evaluated", [], None

    config_file = available_files[0]

    try:

        content = config_file.read_text(
            encoding="utf-8-sig"
        )

        data = yaml.safe_load(content)

    except yaml.constructor.ConstructorError:

        return "Not evaluated", [], None

    except yaml.YAMLError:

        finding = make_finding(
            "CFG001",
            "High",
            "Failed",
            config_file.name,
            "Invalid YAML configuration detected.",
            "Correct the YAML syntax and indentation."
        )

        return "Failed", [finding], None

    except (OSError, UnicodeError, RecursionError):

        return "Not evaluated", [], None

    # External Compose definitions are not resolved

    if isinstance(data, dict) and "include" in data:

        return "Not evaluated", [], None

    services = (
        data.get("services")
        if isinstance(data, dict)
        else None
    )

    if not isinstance(services, dict) or not services:

        finding = make_finding(
            "CFG002",
            "High",
            "Failed",
            config_file.name,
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
                    config_file.name,
                    f"Invalid configuration for service "
                    f"{service_name}.",
                    "Correct the service configuration."
                )
            )

    if findings:

        return "Failed", findings, None

    if any(
        "extends" in settings
        for settings in services.values()
    ):

        return "Not evaluated", [], None

    return "Passed", [], services