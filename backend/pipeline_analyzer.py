from pathlib import Path
from graphlib import TopologicalSorter, CycleError

import yaml

from backend.config_analyzer import make_finding


DEPLOYMENT_WORKFLOWS = {
    "deploy.yml",
    "deploy.yaml",
    "deployment.yml",
    "deployment.yaml",
    "cd.yml",
    "cd.yaml",
    "ci-cd.yml",
    "ci-cd.yaml",
    "build-and-deploy.yml",
    "build-and-deploy.yaml"
}


def get_ancestors(job_id, graph):

    ancestors = set()

    pending = list(graph[job_id])

    while pending:

        current = pending.pop()

        if current not in ancestors:

            ancestors.add(current)

            pending.extend(graph[current])

    return ancestors


def analyze_workflow(workflow_file, project_path):

    findings = []

    workflow_name = workflow_file.relative_to(
        project_path
    ).as_posix()

    deployment_named = (
        workflow_file.name.lower() in DEPLOYMENT_WORKFLOWS
    )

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

    try:

        workflow = yaml.safe_load(
            workflow_file.read_text(
                encoding="utf-8-sig"
            )
        )

    except (yaml.YAMLError, UnicodeError):

        if not deployment_named:

            return None, []

        add_finding(
            "PIPE001",
            "High",
            "Failed",
            "Invalid deployment workflow YAML.",
            "Correct the workflow syntax."
        )

        return "Failed", findings

    except (OSError, RecursionError):

        return (
            ("Not evaluated", [])
            if deployment_named
            else (None, [])
        )

    jobs = (
        workflow.get("jobs")
        if isinstance(workflow, dict)
        else None
    )

    if not isinstance(jobs, dict) or not jobs:

        if not deployment_named:

            return None, []

        add_finding(
            "PIPE001",
            "High",
            "Failed",
            "Workflow does not contain valid jobs.",
            "Define jobs in the deployment workflow."
        )

        return "Failed", findings

    # Avoid treating ordinary CI-only workflows as
    # incomplete deployment pipelines.

    if not deployment_named and "deploy" not in jobs:

        return None, []

    if len(jobs) > 200:

        return "Not evaluated", []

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
                    f"Job {job_id} references missing "
                    f"job {dependency}.",
                    "Define the referenced job or correct its ID."
                )

    if findings:

        return "Failed", findings

    # Detect circular pipeline dependencies

    try:

        list(
            TopologicalSorter(graph).static_order()
        )

    except CycleError:

        add_finding(
            "PIPE004",
            "High",
            "Failed",
            "Circular dependency detected between jobs.",
            "Remove circular job dependencies."
        )

        return "Failed", findings

    # Check the expected deployment stages

    required_stages = {
        "build",
        "test",
        "deploy"
    }

    missing_stages = required_stages - set(jobs)

    if missing_stages:

        missing = ", ".join(
            sorted(missing_stages)
        )

        add_finding(
            "PIPE002",
            "Medium",
            "Warning",
            f"Expected pipeline stages are missing: "
            f"{missing}.",
            "Verify whether equivalent build, test "
            "and deployment stages exist."
        )

        return "Warning", findings

    test_ancestors = get_ancestors(
        "test", graph
    )

    deploy_ancestors = get_ancestors(
        "deploy", graph
    )

    if "build" not in test_ancestors:

        add_finding(
            "PIPE005",
            "Medium",
            "Warning",
            "Test job does not depend on the build job.",
            "Configure the test job to depend on build."
        )

    if not {"build", "test"}.issubset(
        deploy_ancestors
    ):

        add_finding(
            "PIPE006",
            "High",
            "Failed",
            "Deployment does not depend on both build "
            "and test jobs.",
            "Ensure deployment depends on build and test."
        )

    # NEW RULE: Detect deployment gate bypass

    if (
        "gate" in jobs
        and "gate" not in deploy_ancestors
    ):

        add_finding(
            "PIPE007",
            "High",
            "Failed",
            "Deployment bypasses the defined validation gate.",
            "Configure deployment to depend on the gate job."
        )

    if any(
        finding["status"] == "Failed"
        for finding in findings
    ):

        return "Failed", findings

    if findings:

        return "Warning", findings

    # Advanced execution conditions are not verified.

    for job in jobs.values():

        if (
            "if" in job
            or "continue-on-error" in job
            or "uses" in job
        ):

            return "Not evaluated", []

        steps = job.get("steps", [])

        if isinstance(steps, list):

            for step in steps:

                if isinstance(step, dict) and (
                    "if" in step
                    or "continue-on-error" in step
                ):

                    return "Not evaluated", []

    return "Passed", []


# Analyse multiple workflow files

def analyze_pipeline(project_path):

    project_path = Path(project_path)

    workflow_directory = (
        project_path / ".github" / "workflows"
    )

    if not workflow_directory.is_dir():

        return "Not evaluated", []

    workflow_files = sorted([

        file

        for file in workflow_directory.iterdir()

        if file.is_file()
        and file.suffix.lower() in [".yml", ".yaml"]
    ])

    if not workflow_files or len(workflow_files) > 50:

        return "Not evaluated", []

    statuses = []

    findings = []

    for workflow_file in workflow_files:

        status, workflow_findings = analyze_workflow(
            workflow_file,
            project_path
        )

        if status is not None:

            statuses.append(status)

            findings.extend(workflow_findings)

    if not statuses:

        return "Not evaluated", []

    if "Failed" in statuses:

        return "Failed", findings

    if "Warning" in statuses:

        return "Warning", findings

    if "Not evaluated" in statuses:

        return "Not evaluated", findings

    return "Passed", findings