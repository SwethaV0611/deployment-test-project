import argparse
from pathlib import Path

from backend.analysis_engine import analyze_project


REQUIRED_CHECKS = [

    "version_status",

    "configuration_status",

    "environment_status",

    "dependency_status",

    "pipeline_status"
]


def main():

    parser = argparse.ArgumentParser(
        description="M-LDRA Deployment Gate"
    )

    parser.add_argument(
        "project_path",
        help="Path of the project to analyse"
    )

    args = parser.parse_args()

    project_path = Path(
        args.project_path
    ).resolve()

    if not project_path.is_dir():

        print("ERROR: Project folder does not exist.")

        return 2

    required_files = [
        "Dockerfile",
        "pyproject.toml"
    ]

    for filename in required_files:

        if not (project_path / filename).is_file():

            print(
                f"GATE BLOCKED: Missing {filename}"
            )

            return 2

    try:

        result = analyze_project(
            project_path
        )

    except Exception as error:

        print(
            "Analysis failed:",
            type(error).__name__
        )

        print("DEPLOYMENT BLOCKED")

        return 2

    print("\n===================================")
    print("      M-LDRA DEPLOYMENT GATE")
    print("===================================")

    print(
        "Analysis Status:",
        result.get("status")
    )

    print(
        "Total Issues:",
        result.get("total_issues")
    )

    print(
        "Risk Score:",
        result.get("risk_score")
    )

    print(
        "Risk Level:",
        result.get("risk_level")
    )

    print(
        "Analysis Coverage:",
        result.get("analysis_coverage")
    )

    print(
        "Deployment Recommendation:",
        result.get("deployment_decision")
    )

    print("\nValidation Results:")

    for check in REQUIRED_CHECKS:

        print(
            check,
            ":",
            result.get(check, "Not evaluated")
        )

    score = result.get("risk_score")

    approved = (

        result.get("deployment_decision") == "ALLOW"

        and result.get("status") == "Passed"

        and result.get("analysis_coverage") == 100

        and result.get("total_issues") == 0

        and result.get("findings") == []

        and isinstance(score, int)

        and 0 <= score < 25

        and all(
            result.get(check) == "Passed"
            for check in REQUIRED_CHECKS
        )
    )

    if approved:

        print("\nDEPLOYMENT ALLOWED")

        return 0

    print("\nDEPLOYMENT BLOCKED")

    print(
        "Reason:",
        result.get(
            "risk_explanation",
            "Deployment readiness was not verified."
        )
    )

    return 1


if __name__ == "__main__":

    raise SystemExit(main())