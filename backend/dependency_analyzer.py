import re
import tomllib

from pathlib import Path
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name
from packaging.version import Version

from backend.config_analyzer import make_finding


def parse_dependencies(lines):

    dependencies = {}

    for line in lines:

        if not isinstance(line, str):
            raise ValueError("Invalid dependency")

        line = re.split(r"\s+#", line, maxsplit=1)[0].strip()

        if not line or line.startswith("#"):
            continue

        requirement = Requirement(line)

        if (
            requirement.marker
            or requirement.url
            or requirement.extras
        ):
            raise ValueError("Unsupported dependency format")

        name = canonicalize_name(requirement.name)

        if name in dependencies:
            raise ValueError("Duplicate dependency")

        dependencies[name] = requirement

    return dependencies


def analyze_dependencies(project_path):

    project_path = Path(project_path)

    pyproject_file = project_path / "pyproject.toml"
    requirements_file = project_path / "requirements.txt"
    dockerfile = project_path / "Dockerfile"

    findings = []
    incomplete = False

    if not pyproject_file.exists() or not dockerfile.exists():

        return "Not evaluated", findings

    try:

        docker_content = dockerfile.read_text(
            encoding="utf-8"
        )

        install_pattern = (
            r"(?im)^[ \t]*RUN[ \t]+"
            r"(?:python(?:3)?[ \t]+-m[ \t]+)?"
            r"pip(?:3)?[ \t]+install[ \t]+"
            r"(?:--no-cache-dir[ \t]+)?"
            r"-r[ \t]+requirements\.txt[ \t]*$"
        )

        if not re.search(install_pattern, docker_content):

            return "Not evaluated", findings

        if not requirements_file.exists():

            findings.append(
                make_finding(
                    "DEP001",
                    "High",
                    "Failed",
                    "requirements.txt",
                    "Dockerfile references a missing requirements.txt file.",
                    "Include requirements.txt in the deployment project."
                )
            )

            return "Failed", findings

        with open(pyproject_file, "rb") as file:

            project_data = tomllib.load(file)

        project = project_data.get("project", {})

        if not isinstance(project, dict):

            return "Not evaluated", findings

        if "dependencies" in project.get("dynamic", []):

            return "Not evaluated", findings

        declared_dependencies = project.get("dependencies")

        if not isinstance(declared_dependencies, list):

            return "Not evaluated", findings

        required_dependencies = parse_dependencies(
            declared_dependencies
        )

        deployment_dependencies = parse_dependencies(
            requirements_file.read_text(
                encoding="utf-8"
            ).splitlines()
        )

        for name, required in required_dependencies.items():

            if name not in deployment_dependencies:

                findings.append(
                    make_finding(
                        "DEP002",
                        "Medium",
                        "Warning",
                        "requirements.txt",
                        f"Required package {name} is not declared in requirements.txt.",
                        f"Verify and include {required} in requirements.txt."
                    )
                )

                continue

            deployed = deployment_dependencies[name]

            if not required.specifier:
                continue

            specifications = list(deployed.specifier)

            if (
                len(specifications) != 1
                or specifications[0].operator != "=="
                or "*" in specifications[0].version
            ):

                incomplete = True
                continue

            deployed_version = Version(
                specifications[0].version
            )

            if not required.specifier.contains(
                deployed_version,
                prereleases=True
            ):

                findings.append(
                    make_finding(
                        "DEP003",
                        "High",
                        "Failed",
                        "requirements.txt",
                        f"{name}=={deployed_version} does not satisfy the required version {required.specifier}.",
                        f"Select a compatible version of {name} satisfying {required.specifier}."
                    )
                )

    except (OSError, ValueError, TypeError):

        return "Not evaluated", []

    if any(
        finding["status"] == "Failed"
        for finding in findings
    ):

        return "Failed", findings

    if findings:

        return "Warning", findings

    if incomplete:

        return "Not evaluated", findings

    return "Passed", findings