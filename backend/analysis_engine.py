import re
import tomllib

from pathlib import Path
from packaging.specifiers import SpecifierSet
from packaging.version import Version

from backend.config_analyzer import analyze_configuration
from backend.environment_analyzer import analyze_environment

from backend.dependency_analyzer import analyze_dependencies

from backend.pipeline_analyzer import analyze_pipeline

from backend.risk_assessment import assess_risk

# PYTHON VERSION ANALYSIS

def analyze_python_version(project_path):

    project_path = Path(project_path)

    toml_file = project_path / "pyproject.toml"

    docker_file = project_path / "Dockerfile"

    if not toml_file.is_file() or not docker_file.is_file():

        return {
            "status": "Not evaluated",
            "message": "Required files are missing."
        }

    try:

        with toml_file.open("rb") as file:

            project_data = tomllib.load(file)

        required_version = project_data.get(
            "project", {}
        ).get("requires-python")

        docker_content = docker_file.read_text(
            encoding="utf-8"
        )

        stages = re.findall(
            r"^[ \t]*FROM[ \t]+",
            docker_content,
            re.MULTILINE | re.IGNORECASE
        )

        match = re.search(
            r"^[ \t]*FROM[ \t]+python:(\d+\.\d+\.\d+)(?=[-\s]|$)",
            docker_content,
            re.MULTILINE | re.IGNORECASE
        )

        if not required_version or not match or len(stages) != 1:

            return {
                "status": "Not evaluated",
                "message": "Supported version information not found."
            }

        deployment_version = match.group(1)

        compatible = SpecifierSet(
            required_version
        ).contains(
            Version(deployment_version)
        )

        if not compatible:

            return {
                "status": "Failed",
                "severity": "High",
                "required_version": required_version,
                "deployment_version": deployment_version,
                "message": "Python version incompatibility detected.",
                "recommendation": "Use a compatible Python version in the Dockerfile."
            }

        return {
            "status": "Passed",
            "severity": "None",
            "required_version": required_version,
            "deployment_version": deployment_version,
            "message": "Python version compatibility check passed.",
            "recommendation": "No correction required for this check."
        }

    except (OSError, ValueError, TypeError, AttributeError):

        return {
            "status": "Not evaluated",
            "message": "Unable to analyse project files."
        }


# COMMON ANALYSIS ENGINE

def _analyze_base_project(project_path):

    version_result = analyze_python_version(
        project_path
    )

    config_status, config_findings, services = (
        analyze_configuration(project_path)
    )

    env_status, env_findings = analyze_environment(
        project_path,
        services
    )

    findings = []

    if version_result["status"] == "Failed":

        findings.append({

            "rule_id": "VER001",

            "severity": "High",

            "status": "Failed",

            "file": "pyproject.toml and Dockerfile",

            "message": version_result["message"],

            "recommendation": (
                version_result["recommendation"]
            )
        })

    findings.extend(config_findings)

    findings.extend(env_findings)

    severity_weights = {

        "Critical": 10,

        "High": 7,

        "Medium": 4,

        "Low": 1
    }

    findings.sort(

        key=lambda item: severity_weights.get(
            item["severity"], 0
        ),

        reverse=True
    )

    result = dict(version_result)

    result["version_status"] = version_result["status"]

    result["configuration_status"] = config_status

    result["environment_status"] = env_status

    result["total_issues"] = len(findings)

    result["findings"] = findings

    if findings:

        if any(
            finding["status"] == "Failed"
            for finding in findings
        ):

            result["status"] = "Failed"

        else:

            result["status"] = "Warning"

        result["severity"] = findings[0]["severity"]

        result["message"] = findings[0]["message"]

        result["recommendation"] = (
            findings[0]["recommendation"]
        )

    return result

def analyze_project(project_path):

    result = _analyze_base_project(project_path)

    dependency_status, dependency_findings = (
        analyze_dependencies(project_path)
    )

    pipeline_status, pipeline_findings = (
        analyze_pipeline(project_path)
    )

    result["dependency_status"] = dependency_status

    result["pipeline_status"] = pipeline_status

    findings = (
        result.get("findings", [])
        + dependency_findings
        + pipeline_findings
    )

    severity_order = {
        "Critical": 4,
        "High": 3,
        "Medium": 2,
        "Low": 1
    }

    findings.sort(

        key=lambda finding: severity_order.get(
            finding["severity"], 0
        ),

        reverse=True
    )

    result["findings"] = findings

    result["total_issues"] = len(findings)

    if findings:

        if any(
            finding["status"] == "Failed"
            for finding in findings
        ):

            result["status"] = "Failed"

        else:

            result["status"] = "Warning"

        result["severity"] = findings[0]["severity"]

        result["message"] = findings[0]["message"]

        result["recommendation"] = (
            findings[0]["recommendation"]
        )

    risk_result = assess_risk(result)

    result.update(risk_result)

    return result