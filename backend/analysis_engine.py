import re
import shlex
import tomllib

from pathlib import Path

from packaging.specifiers import SpecifierSet
from packaging.version import Version

from backend.config_analyzer import analyze_configuration
from backend.environment_analyzer import analyze_environment
from backend.dependency_analyzer import analyze_dependencies
from backend.pipeline_analyzer import analyze_pipeline
from backend.risk_assessment import assess_risk


# --------------------------------------------------
# IDENTIFY PROJECT DIRECTORY
# --------------------------------------------------

def find_version_directory(project_path, services=None):

    project_path = Path(project_path)

    directories = [
        project_path,
        project_path / "backend",
        project_path / "app"
    ]

    candidates = [

        directory

        for directory in directories

        if (
            (directory / "Dockerfile").is_file()
            and
            (directory / "pyproject.toml").is_file()
        )
    ]

    # More than one candidate is ambiguous

    if len(candidates) != 1:

        return None

    directory = candidates[0]

    if directory == project_path:

        return directory

    # Check that the nested directory is explicitly
    # referenced by a supported Compose build context.

    if not isinstance(services, dict):

        return None

    expected_context = directory.name

    for settings in services.values():

        build = settings.get("build")

        if isinstance(build, str):

            context = build
            dockerfile = "Dockerfile"

        elif isinstance(build, dict):

            context = build.get("context", ".")
            dockerfile = build.get(
                "dockerfile",
                "Dockerfile"
            )

        else:

            continue

        if not isinstance(context, str):

            continue

        context = context.removeprefix("./").rstrip("/")

        if (
            context == expected_context
            and dockerfile == "Dockerfile"
        ):

            return directory

    return None


# --------------------------------------------------
# MULTI-STAGE DOCKERFILE ANALYSIS
# --------------------------------------------------

def extract_python_version(docker_content):

    aliases = {}

    final_version = None

    stage_found = False

    for line in docker_content.splitlines():

        line = line.strip()

        if not re.match(
            r"^FROM(?:\s|$)",
            line,
            re.IGNORECASE
        ):

            continue

        stage_found = True

        if line.endswith("\\"):

            return None

        parts = shlex.split(
            line,
            comments=True
        )[1:]

        # Support a simple platform flag

        while parts and parts[0].startswith("--"):

            if not parts[0].startswith("--platform="):

                return None

            parts = parts[1:]

        if not parts:

            return None

        image = parts[0]

        alias = None

        if len(parts) == 3 and parts[1].lower() == "as":

            alias = parts[2].lower()

        elif len(parts) != 1:

            return None

        # Check whether this stage inherits an earlier stage

        if image.lower() in aliases:

            version = aliases[image.lower()]

        else:

            match = re.fullmatch(
                r"(?:docker\.io/)?"
                r"(?:library/)?"
                r"python:"
                r"(\d+\.\d+(?:\.\d+)?)"
                r"(?:-[A-Za-z0-9_.-]+)?",
                image,
                re.IGNORECASE
            )

            version = (
                match.group(1)
                if match
                else None
            )

        if alias:

            aliases[alias] = version

        final_version = version

    return final_version if stage_found else None


# --------------------------------------------------
# PYTHON VERSION COMPATIBILITY
# --------------------------------------------------

def check_version_compatibility(
    required_version,
    deployment_version
):

    specifiers = SpecifierSet(required_version)

    parts = deployment_version.split(".")

    # Exact three-part version

    if len(parts) == 3:

        return (
            "Passed"
            if specifiers.contains(
                Version(deployment_version)
            )
            else "Failed"
        )

    # Two-part version represents an unspecified patch.

    if len(parts) != 2:

        return "Not evaluated"

    major, minor = map(int, parts)

    candidate_patches = {0, 1}

    for specifier in specifiers:

        # Only evaluate supported numerical constraints.

        if specifier.operator == "===":

            return "Not evaluated"

        if not re.fullmatch(
            r"\d+(?:\.\d+){0,2}(?:\.\*)?",
            specifier.version
        ):

            return "Not evaluated"

        release = Version(
            specifier.version.removesuffix(".*")
        ).release

        patch = release[2] if len(release) >= 3 else 0

        candidate_patches.update([
            max(0, patch - 1),
            patch,
            patch + 1
        ])

    outcomes = [

        specifiers.contains(
            Version(f"{major}.{minor}.{patch}")
        )

        for patch in candidate_patches
    ]

    if all(outcomes):

        return "Passed"

    if not any(outcomes):

        return "Failed"

    # Some patch versions satisfy the requirements,
    # while others do not.

    return "Not evaluated"


# --------------------------------------------------
# PYTHON VERSION VALIDATION
# --------------------------------------------------

def analyze_python_version(project_path, services=None):

    project_path = Path(project_path)

    directory = find_version_directory(
        project_path,
        services
    )

    if directory is None:

        return {
            "status": "Not evaluated",
            "message": (
                "Required version files are missing "
                "or their deployment context is ambiguous."
            )
        }

    toml_file = directory / "pyproject.toml"

    docker_file = directory / "Dockerfile"

    file_description = (
        f"{toml_file.relative_to(project_path).as_posix()}"
        " and "
        f"{docker_file.relative_to(project_path).as_posix()}"
    )

    try:

        with toml_file.open("rb") as file:

            project_data = tomllib.load(file)

        required_version = project_data.get(
            "project", {}
        ).get("requires-python")

        docker_content = docker_file.read_text(
            encoding="utf-8-sig"
        )

        deployment_version = extract_python_version(
            docker_content
        )

        if not required_version or not deployment_version:

            return {
                "status": "Not evaluated",
                "message": (
                    "Supported Python version information "
                    "could not be identified."
                )
            }

        status = check_version_compatibility(
            required_version,
            deployment_version
        )

        result = {
            "status": status,
            "required_version": required_version,
            "deployment_version": deployment_version,
            "file": file_description
        }

        if status == "Failed":

            result.update({
                "severity": "High",
                "message": (
                    "Python version incompatibility detected."
                ),
                "recommendation": (
                    "Use a compatible Python version "
                    "in the Dockerfile."
                )
            })

        elif status == "Passed":

            result.update({
                "severity": "None",
                "message": (
                    "Python version compatibility check passed."
                ),
                "recommendation": (
                    "No correction required for this check."
                )
            })

        else:

            result.update({
                "severity": "None",
                "message": (
                    "Python patch version compatibility "
                    "could not be confirmed."
                ),
                "recommendation": (
                    "Specify an exact compatible Python version."
                )
            })

        return result

    except (
        OSError,
        ValueError,
        TypeError,
        AttributeError
    ):

        return {
            "status": "Not evaluated",
            "message": "Unable to analyse project version files."
        }


# --------------------------------------------------
# COMPLETE STATIC ANALYSIS ENGINE
# --------------------------------------------------

def analyze_project(project_path):

    project_path = Path(project_path)

    # 1. Configuration validation

    config_status, config_findings, services = (
        analyze_configuration(project_path)
    )

    # 2. Python version validation

    version_result = analyze_python_version(
        project_path,
        services
    )

    # 3. Environment validation

    env_status, env_findings = analyze_environment(
        project_path,
        services
    )

    # 4. Dependency validation

    dependency_directory = find_version_directory(
        project_path,
        services
    )

    if dependency_directory is None:

        dependency_status = "Not evaluated"

        dependency_findings = []

    else:

        dependency_status, dependency_findings = (
            analyze_dependencies(
                dependency_directory,
                report_root=project_path
            )
        )

    # 5. Pipeline validation

    pipeline_status, pipeline_findings = (
        analyze_pipeline(project_path)
    )

    # Combine all findings

    findings = []

    if version_result["status"] == "Failed":

        findings.append({
            "rule_id": "VER001",
            "severity": "High",
            "status": "Failed",
            "file": version_result.get(
                "file",
                "pyproject.toml and Dockerfile"
            ),
            "message": version_result["message"],
            "recommendation": (
                version_result["recommendation"]
            )
        })

    findings.extend(config_findings)
    findings.extend(env_findings)
    findings.extend(dependency_findings)
    findings.extend(pipeline_findings)

    severity_order = {
        "Critical": 4,
        "High": 3,
        "Medium": 2,
        "Low": 1
    }

    findings.sort(
        key=lambda finding: severity_order.get(
            finding["severity"],
            0
        ),
        reverse=True
    )

    result = dict(version_result)

    result.update({
        "version_status": version_result["status"],
        "configuration_status": config_status,
        "environment_status": env_status,
        "dependency_status": dependency_status,
        "pipeline_status": pipeline_status,
        "findings": findings,
        "total_issues": len(findings)
    })

    statuses = [
        result["version_status"],
        result["configuration_status"],
        result["environment_status"],
        result["dependency_status"],
        result["pipeline_status"]
    ]

    if (
        "Failed" in statuses
        or any(
            finding["status"] == "Failed"
            for finding in findings
        )
    ):

        result["status"] = "Failed"

    elif "Warning" in statuses or findings:

        result["status"] = "Warning"

    elif all(status == "Passed" for status in statuses):

        result["status"] = "Passed"

    else:

        result["status"] = "Not evaluated"

    if findings:

        result["severity"] = findings[0]["severity"]

        result["message"] = findings[0]["message"]

        result["recommendation"] = (
            findings[0]["recommendation"]
        )

    elif result["status"] == "Not evaluated":

        result["severity"] = "None"

        result["message"] = (
            "Some deployment validation layers "
            "could not be evaluated."
        )

        result["recommendation"] = (
            "Review missing or unsupported deployment files."
        )

    elif result["status"] == "Passed":

        result["severity"] = "None"

        result["message"] = (
            "All implemented deployment validation "
            "layers passed."
        )

        result["recommendation"] = (
            "Continue with the remaining deployment checks."
        )

    # Existing M-LDRA risk assessment

    risk_result = assess_risk(result)

    result.update(risk_result)

    return result