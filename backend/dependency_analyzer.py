import re
import tomllib

from pathlib import Path

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name
from packaging.version import Version

from backend.config_analyzer import make_finding


REQUIREMENT_FILES = [
    "requirements.txt",
    "requirements-prod.txt",
    "requirements/production.txt"
]


def parse_dependencies(lines):

    dependencies = {}

    uncertain_names = set()

    incomplete = False

    for line in lines:

        if not isinstance(line, str):

            incomplete = True
            continue

        line = re.split(
            r"\s+#",
            line,
            maxsplit=1
        )[0].strip()

        if not line or line.startswith("#"):

            continue

        try:

            requirement = Requirement(line)

        except ValueError:

            incomplete = True
            continue

        name = canonicalize_name(requirement.name)

        # Conditional and URL dependencies require
        # additional context.

        if requirement.marker or requirement.url:

            incomplete = True

            uncertain_names.add(name)

            dependencies.pop(name, None)

            continue

        if (
            name in dependencies
            or name in uncertain_names
        ):

            incomplete = True

            uncertain_names.add(name)

            dependencies.pop(name, None)

            continue

        dependencies[name] = requirement

    return dependencies, incomplete, uncertain_names


# Identify a supported dependency installation command

def extract_requirements_file(docker_content):

    docker_content = re.sub(
        r"\\\s*\n",
        " ",
        docker_content
    )

    lines = [

        line.strip()

        for line in docker_content.splitlines()

        if line.strip()
        and not line.lstrip().startswith("#")
    ]

    stages = [

        index

        for index, line in enumerate(lines)

        if re.match(
            r"^FROM\s+",
            line,
            re.IGNORECASE
        )
    ]

    if not stages:

        return None, []

    # Analyse installation commands in the final stage.

    lines = lines[stages[-1]:]

    install_pattern = (
        r"^RUN\s+"
        r"(?:(?:python(?:3)?\s+-m\s+)?"
        r"pip(?:3)?|uv\s+pip)"
        r"\s+install\s+"
        r"(?:(?:--no-cache-dir|--upgrade|-U)\s+)*"
        r"(?:-r\s+|--requirement(?:=|\s+))"
        r"(\S+)"
        r"(?:\s+(?:--no-cache-dir|--upgrade|-U))*"
        r"\s*$"
    )

    matches = []

    for index, line in enumerate(lines):

        match = re.fullmatch(
            install_pattern,
            line,
            re.IGNORECASE
        )

        if match:

            filename = (
                match.group(1)
                .strip("'\"")
                .removeprefix("./")
            )

            if filename not in REQUIREMENT_FILES:

                return None, []

            matches.append(
                (filename, lines[:index])
            )

        elif (
            re.match(r"^RUN\s+", line, re.IGNORECASE)
            and re.search(r"\b(?:pip3?|uv)\b", line)
            and re.search(r"\b(?:install|sync)\b", line)
        ):

            # Other installation commands could change
            # dependency resolution.

            return None, []

    if len(matches) != 1:

        return None, []

    return matches[0]


# Analyse dependency compatibility

def analyze_dependencies(project_path, report_root=None):

    project_path = Path(project_path)

    report_root = (
        Path(report_root)
        if report_root is not None
        else project_path
    )

    pyproject_file = project_path / "pyproject.toml"

    dockerfile = project_path / "Dockerfile"

    findings = []

    if not pyproject_file.is_file():

        return "Not evaluated", []

    if not dockerfile.is_file():

        return "Not evaluated", []

    try:

        docker_content = dockerfile.read_text(
            encoding="utf-8-sig"
        )

        filename, preceding_instructions = (
            extract_requirements_file(docker_content)
        )

        if filename is None:

            return "Not evaluated", []

        requirements_file = project_path / filename

        report_file = requirements_file.relative_to(
            report_root
        ).as_posix()

        if not requirements_file.is_file():

            # A previous build instruction might create
            # the requirements file dynamically.

            for instruction in preceding_instructions:

                upper = instruction.upper()

                if (
                    upper.startswith("RUN ")
                    or upper.startswith("ADD ")
                    or (
                        upper.startswith("COPY ")
                        and (
                            "--FROM" in upper
                            or "[" in instruction
                        )
                    )
                ):

                    return "Not evaluated", []

                if upper.startswith("COPY "):

                    parts = instruction.split()

                    if (
                        len(parts) != 3
                        or parts[1].removeprefix("./")
                        not in [".", "", filename]
                    ):

                        return "Not evaluated", []

            findings.append(
                make_finding(
                    "DEP001",
                    "High",
                    "Failed",
                    report_file,
                    f"Dockerfile references a missing "
                    f"{filename} file.",
                    "Include the referenced dependency "
                    "file in the deployment project."
                )
            )

            return "Failed", findings

        with pyproject_file.open("rb") as file:

            project_data = tomllib.load(file)

        project = project_data.get("project", {})

        if not isinstance(project, dict):

            return "Not evaluated", []

        if "dependencies" in project.get("dynamic", []):

            return "Not evaluated", []

        declared_dependencies = project.get("dependencies")

        if not isinstance(declared_dependencies, list):

            return "Not evaluated", []

        required, required_incomplete, _ = (
            parse_dependencies(declared_dependencies)
        )

        deployed, deployed_incomplete, uncertain = (
            parse_dependencies(
                requirements_file.read_text(
                    encoding="utf-8-sig"
                ).splitlines()
            )
        )

        incomplete = (
            required_incomplete or deployed_incomplete
        )

        for name, requirement in required.items():

            if name not in deployed:

                if deployed_incomplete or name in uncertain:

                    incomplete = True
                    continue

                findings.append(
                    make_finding(
                        "DEP002",
                        "Medium",
                        "Warning",
                        report_file,
                        f"Required package {name} is not "
                        f"declared in {filename}.",
                        f"Verify and include {requirement}."
                    )
                )

                continue

            installed = deployed[name]

            if not requirement.extras.issubset(
                installed.extras
            ):

                incomplete = True

            if not requirement.specifier:

                continue

            specifications = list(installed.specifier)

            if (
                len(specifications) != 1
                or specifications[0].operator != "=="
                or "*" in specifications[0].version
            ):

                incomplete = True
                continue

            try:

                installed_version = Version(
                    specifications[0].version
                )

            except ValueError:

                incomplete = True
                continue

            if not requirement.specifier.contains(
                installed_version,
                prereleases=True
            ):

                findings.append(
                    make_finding(
                        "DEP003",
                        "High",
                        "Failed",
                        report_file,
                        f"{name}=={installed_version} does "
                        f"not satisfy the required version "
                        f"{requirement.specifier}.",
                        f"Select a compatible version "
                        f"of {name} satisfying "
                        f"{requirement.specifier}."
                    )
                )

    except (
        OSError,
        ValueError,
        TypeError,
        AttributeError
    ):

        return "Not evaluated", []

    if any(
        finding["status"] == "Failed"
        for finding in findings
    ):

        return "Failed", findings

    if findings:

        return "Warning", findings

    if incomplete:

        return "Not evaluated", []

    return "Passed", []