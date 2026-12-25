import re

from pathlib import Path

from backend.config_analyzer import make_finding


def analyze_environment(project_path, services):

    if services is None:

        return "Not evaluated", []

    required_variables = set()

    for settings in services.values():

        environment = settings.get("environment", {})

        if not isinstance(environment, dict):

            continue

        for value in environment.values():

            if isinstance(value, str):

                match = re.fullmatch(
                    r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::)?\?[^}]*\}",
                    value
                )

                if match:

                    required_variables.add(
                        match.group(1)
                    )

    if not required_variables:

        return "Not evaluated", []

    env_file = Path(project_path) / ".env.example"

    if not env_file.is_file():

        return "Not evaluated", []

    try:

        content = env_file.read_text(
            encoding="utf-8-sig"
        )

    except (OSError, UnicodeError):

        return "Not evaluated", []

    declared_variables = set()

    for line in content.splitlines():

        match = re.match(
            r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=",
            line
        )

        if match:

            declared_variables.add(
                match.group(1)
            )

    missing_variables = (
        required_variables - declared_variables
    )

    findings = []

    for variable in sorted(missing_variables):

        findings.append(

            make_finding(
                "ENV001",
                "Medium",
                "Warning",
                ".env.example",
                f"Required variable {variable} is not declared.",
                f"Document {variable} and verify its deployment value."
            )
        )

    if findings:

        return "Warning", findings

    return "Passed", []