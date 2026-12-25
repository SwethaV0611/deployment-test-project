from pathlib import Path
from graphlib import TopologicalSorter, CycleError

import yaml

from backend.config_analyzer import make_finding


def get_ancestors(job_id, graph):

    ancestors = set()
    pending = list(graph[job_id])

    while pending:

        current = pending.pop()

        if current not in ancestors:

            ancestors.add(current)

            pending.extend(graph[current])

    return ancestors


def analyze_pipeline(project_path):

    workflow_name = ".github/workflows/deploy.yml"

    workflow_file = Path(project_path) / workflow_name

    findings = []

    def add_finding(
        rule_id,
        severity,
        status,
        message,
        recommendation
    ):

        findings.append(
            make_finding(
                rule_id,
                severity,
                status,
                workflow_name,
                message,
                recommendation
            )
        )

    if not workflow_file.exists():

        return "Not evaluated", findings

    try:

        workflow = yaml.safe_load(
            workflow_file.read_text(encoding="utf-8")
        )

    except (yaml.YAMLError, UnicodeError):

        add_finding(
            "PIPE001",
            "High",
            "Failed",
            "Invalid workflow YAML.",
            "Correct the syntax of deploy.yml."
        )

        return "Failed", findings

    except OSError:

        return "Not evaluated", findings

    if not isinstance(workflow, dict):

        add_finding(
            "PIPE001",
            "High",
            "Failed",
            "Workflow configuration must be a mapping.",
            "Define a valid GitHub Actions workflow."
        )

        return "Failed", findings

    jobs = workflow.get("jobs")

    if not isinstance(jobs, dict) or not jobs:

        add_finding(
            "PIPE001",
            "High",
            "Failed",
            "Workflow does not contain valid jobs.",
            "Define jobs in the workflow."
        )

        return "Failed", findings

    if len(jobs) > 200:

        return "Not evaluated", findings

    graph = {}

    for job_id, job in jobs.items():

        if (
            not isinstance(job_id, str)
            or not isinstance(job, dict)
        ):

            add_finding(
                "PIPE001",
                "High",
                "Failed",
                "Invalid job definition.",
                "Correct the workflow job structure."
            )

            return "Failed", findings

        needs = job.get("needs", [])

        if isinstance(needs, str):

            needs = [needs]

        if (
            not isinstance(needs, list)
            or not all(
                isinstance(value, str)
                for value in needs
            )
        ):

            add_finding(
                "PIPE001",
                "High",
                "Failed",
                f"Invalid needs property in job {job_id}.",
                "Use a job ID or a list of job IDs."
            )

            return "Failed", findings

        graph[job_id] = set(needs)

        for dependency in needs:

            if dependency not in jobs:

                add_finding(
                    "PIPE003",
                    "High",
                    "Failed",
                    f"Job {job_id} references missing job {dependency}.",
                    "Define the referenced job or correct its ID."
                )

    if findings:

        return "Failed", findings

    try:

        list(
            TopologicalSorter(graph).static_order()
        )

    except CycleError:

        add_finding(
            "PIPE004",
            "High",
            "Failed",
            "Circular dependency detected between pipeline jobs.",
            "Remove circular job dependencies."
        )

        return "Failed", findings

    required_stages = {
        "build",
        "test",
        "deploy"
    }

    missing_stages = required_stages - set(jobs)

    if missing_stages:

        missing = ", ".join(sorted(missing_stages))

        add_finding(
            "PIPE002",
            "Medium",
            "Warning",
            f"Expected pipeline stages are missing: {missing}.",
            "Verify the build, test and deploy job definitions."
        )

        return "Warning", findings

    test_ancestors = get_ancestors("test", graph)

    deploy_ancestors = get_ancestors("deploy", graph)

    if "build" not in test_ancestors:

        add_finding(
            "PIPE005",
            "Medium",
            "Warning",
            "Test job does not depend on the build job.",
            "Configure the test job to depend on build."
        )

    if not {"build", "test"}.issubset(deploy_ancestors):

        add_finding(
            "PIPE006",
            "High",
            "Failed",
            "Deployment does not depend on both build and test jobs.",
            "Configure deployment to depend on the test stage and ensure test depends on build."
        )

    if any(
        finding["status"] == "Failed"
        for finding in findings
    ):

        return "Failed", findings

    if findings:

        return "Warning", findings

    # Advanced conditional execution is not verified.
    for job in jobs.values():

        if (
            "if" in job
            or "continue-on-error" in job
            or "uses" in job
        ):

            return "Not evaluated", findings

        steps = job.get("steps", [])

        if isinstance(steps, list):

            for step in steps:

                if isinstance(step, dict) and (
                    "if" in step
                    or "continue-on-error" in step
                ):

                    return "Not evaluated", findings

    return "Passed", findings