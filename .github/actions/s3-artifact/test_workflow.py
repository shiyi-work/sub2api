"""Offline release wiring checks. Only the composite action's Bash guard is run."""
from pathlib import Path
import subprocess
import unittest

import yaml


ACTION = Path(__file__).resolve().parent
STEPS = yaml.safe_load((ACTION / "action.yml").read_text())["runs"]["steps"]
RELEASE = yaml.safe_load((ACTION.parents[1] / "workflows/release.yml").read_text())


class WorkflowTests(unittest.TestCase):
    def test_preflight_before_oidc(self):
        guard = STEPS[0]
        self.assertEqual(guard["shell"], "bash")
        self.assertNotIn("if", guard)
        self.assertEqual(guard["env"], {"BUCKET": "${{ inputs.bucket }}", "REGION": "${{ inputs.region }}",
                                        "ROLE": "${{ inputs.role-arn }}"})
        trusted = {
            "GITHUB_REPOSITORY": "shiyi-work/sub2api", "GITHUB_REPOSITORY_ID": "1503367311",
            "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_REF": "refs/heads/main",
            "BUCKET": "shiyi-work-repos-apse1", "REGION": "ap-southeast-1",
            "ROLE": "fixture", "ACTIONS_ID_TOKEN_REQUEST_URL": "https://example.invalid/", "PATH": "",
        }

        def accepted(**changes):
            # Never inherit runner credentials or execute any setup/transfer steps.
            result = subprocess.run(["/bin/bash", "--noprofile", "--norc", "-c", guard["run"]],
                                    env=trusted | changes, capture_output=True, timeout=5)
            return result.returncode == 0

        self.assertTrue(accepted())
        self.assertTrue(accepted(GITHUB_EVENT_NAME="push", GITHUB_REF="refs/tags/v1.2.3"))
        for key, value in [
            ("GITHUB_REPOSITORY", "shiyi-log/sub2api"), ("GITHUB_REPOSITORY", "shiyi-work/other"),
            ("GITHUB_REPOSITORY_ID", "42"), ("GITHUB_EVENT_NAME", "pull_request"),
            ("GITHUB_REF", "refs/heads/dev"), ("GITHUB_REF", "refs/tags/gateway-v1"),
            ("BUCKET", "old-bucket"), ("REGION", "us-east-1"), ("ROLE", ""),
            ("ACTIONS_ID_TOKEN_REQUEST_URL", ""),
        ]:
            with self.subTest(key=key, value=value):
                self.assertFalse(accepted(**{key: value}))

    def test_oidc_credentials_scoped_to_transfer(self):
        oidc = next(step for step in STEPS if step.get("id") == "oidc")
        self.assertTrue(oidc["uses"].startswith("aws-actions/configure-aws-credentials@"))
        self.assertEqual(oidc["with"]["role-to-assume"], "${{ inputs.role-arn }}")
        self.assertIs(oidc["with"]["output-env-credentials"], False)
        self.assertIs(oidc["with"]["output-credentials"], True)
        users = [step.get("id") for step in STEPS if "steps.oidc.outputs." in str(step)]
        self.assertEqual(users, ["transfer"])
        transfer = next(step for step in STEPS if step.get("id") == "transfer")
        self.assertEqual(transfer["env"]["AWS_EC2_METADATA_DISABLED"], "true")
        self.assertEqual(transfer["env"]["AWS_SESSION_TOKEN"], "${{ steps.oidc.outputs.aws-session-token }}")

    def test_trusted_release_jobs_and_tooling_allowlist(self):
        self.assertEqual(RELEASE["permissions"], {"contents": "read"})
        jobs = RELEASE["jobs"]
        writers = {name for name, job in jobs.items() if job.get("permissions", {}).get("id-token") == "write"}
        self.assertEqual(writers, {"prepare", "build-frontend", "build-binaries", "release"})
        scope = ("github.repository == 'shiyi-work/sub2api' && "
                 "(github.event_name == 'push' || github.event_name == 'workflow_dispatch') && "
                 "(github.ref == 'refs/heads/main' || startsWith(github.ref, 'refs/tags/v'))")
        uploads, downloads = [], []
        for name, job in jobs.items():
            for step in job["steps"]:
                if not step.get("uses", "").endswith("/.github/actions/s3-artifact"):
                    continue
                self.assertIn(name, writers)
                inputs = step["with"]
                self.assertIn(inputs["operation"], ("upload", "download"))
                artifacts = uploads if inputs["operation"] == "upload" else downloads
                artifacts.append(inputs.get("name") or inputs.get("pattern"))
                self.assertEqual(inputs["bucket"], "${{ vars.S3_ARTIFACT_BUCKET }}")
                self.assertEqual(inputs["region"], "${{ vars.S3_ARTIFACT_REGION }}")
                self.assertEqual(inputs["role-arn"], "${{ vars.S3_ARTIFACT_ROLE_ARN }}")
                dry = "(env.DRY_RUN == 'true') && " if inputs.get("name") == "release-dry-run-report" else ""
                self.assertEqual(" ".join(step["if"].split()), "${{ " + dry + scope + " }}")
                if inputs["operation"] == "upload" and inputs["name"] == "release-tooling":
                    files = ["release_matrix.py", "requirements-release.txt", "release-images.sh"]
                    expected = ["${{ runner.temp }}/release-tools/" + file for file in files]
                    self.assertCountEqual(inputs["path"].splitlines(), expected)
        shared = ["release-tooling", "frontend-dist", "version-file"]
        binary = "release-binary-${{ matrix.goos }}-${{ matrix.goarch }}"
        self.assertCountEqual(uploads, shared + [binary, "release-dry-run-report"])
        self.assertCountEqual(downloads, shared + ["release-tooling", "release-binary-*"])
