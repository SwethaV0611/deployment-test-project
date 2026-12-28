import re

from pathlib import Path

from backend.config_analyzer import make_finding


ENVIRONMENT_TEMPLATES = [
    ".env.example",
    ".env.sample",
    ".env.template",
    ".env.dist"
]


REQUIRED_PATTERN = re.compile(
    r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::)?\?[^{}]*\}"
)


def get_declared_variables(env_file):

    content = env_file.read_text(
        encoding="utf-8-sig"
    )

    declared_variables = set()

    for line in content.splitlines():

        match = re.match(
            r"^\s*(?:export\s+)?"
            r"([A-Za-z_][A-Za-z0-9_]*)\s*=",
            line
        )

        if match:

            declared_variables.add(
                match.group(1)
            )

    return declared_variables


def analyze_environment(project_path, services):

    if services is None:

        return "Not evaluated", []

    project_path = Path(project_path)

    required_variables = set()

    incomplete = False

    for settings in services.values():

        environment = settings.get(
            "environment", {}
        )

        values = []

        # Format 1: YAML mapping

        if isinstance(environment, dict):

            values = list(
                environment.values()
            )

        # Format 2: YAML list

        elif isinstance(environment, list):

            for item in environment:

                if not isinstance(item, str):

                    incomplete = True

                    continue

                if "=" in item:

                    value = item.split("=", 1)[1]

                    values.append(value)

        else:

            incomplete = True

            continue

        for value in values:

            if not isinstance(value, str):

                continue

            # Ignore escaped dollar signs.

            value = value.replace("$$", "\x00")

            matches = list(
                REQUIRED_PATTERN.finditer(value)
            )

            for match in matches:

                required_variables.add(
                    match.group(1)
                )

            possible_required = re.findall(
                r"\$\{[A-Za-z_][A-Za-z0-9_]*"
                r"(?::)?\?",
                value
            )

            if len(possible_required) != len(matches):

                incomplete = True

    if not required_variables:

        return "Not evaluated", []

    available_templates = [

        project_path / filename

        for filename in ENVIRONMENT_TEMPLATES

        if (project_path / filename).is_file()
    ]

    if not available_templates:

        return "Not evaluated", []

    try:

        declarations = [

            get_declared_variables(env_file)

            for env_file in available_templates
        ]

    except (OSError, UnicodeError):

        return "Not evaluated", []

    # Different templates may belong to different
    # deployment environments.

    if any(
        variables != declarations[0]
        for variables in declarations[1:]
    ):

        return "Not evaluated", []

    declared_variables = declarations[0]

    env_filename = available_templates[0].name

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
                env_filename,
                f"Required variable {variable} "
                f"is not declared.",
                f"Document {variable} and verify "
                f"its deployment value."
            )
        )

    if findings:

        return "Warning", findings

    if incomplete:

        return "Not evaluated", []

    return "Passed", []