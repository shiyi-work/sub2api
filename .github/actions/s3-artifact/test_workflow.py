"""Offline release wiring checks. Only guards and local Git operations run."""
import os
from pathlib import Path
import subprocess
import tempfile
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
        self.assertEqual(writers, {"build-frontend", "build-binaries", "release"})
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
        binary = "release-binary-${{ matrix.goos }}-${{ matrix.goarch }}"
        self.assertCountEqual(uploads, ["frontend-dist", binary, "release-dry-run-report"])
        self.assertCountEqual(downloads, ["frontend-dist", "release-binary-*"])
        for job in ("build-binaries", "release"):
            steps = jobs[job]["steps"]
            checkout = next(x for x in steps if x.get("with", {}).get("path") == ".artifact-tool")
            self.assertEqual(checkout["with"]["ref"], "${{ github.sha }}")
            self.assertFalse(checkout["with"]["persist-credentials"])
            self.assertIn("/sub2api/.github/release-tools/", checkout["with"]["sparse-checkout"])
            install = next(x for x in steps if "cp .artifact-tool/sub2api/.github/release-tools/" in x.get("run", ""))
            self.assertLess(steps.index(checkout), steps.index(install))
            self.assertLess(steps.index(install), next(i for i, x in enumerate(steps)
                                                     if "/.github/actions/s3-artifact" in x.get("uses", "")))

    def test_mirror_rejected_before_checkout_and_oidc(self):
        prepare = RELEASE["jobs"]["prepare"]
        self.assertEqual(prepare["if"], "${{ github.repository == 'shiyi-work/sub2api' && "
                         "github.repository_id == '1503367311' }}")
        self.assertEqual(prepare["permissions"], {"contents": "read"})
        guard = prepare["steps"][0]
        self.assertNotIn("if", guard)
        for repo, rid, expected in (("shiyi-work/sub2api", "1503367311", True),
                                    ("shiyi-log/sub2api", "1305003794", False),
                                    ("shiyi-work/sub2api", "42", False)):
            with self.subTest(repo=repo, rid=rid):
                result = subprocess.run(["/bin/bash", "-c", guard["run"]], capture_output=True, timeout=5,
                                        env={"GITHUB_REPOSITORY": repo, "GITHUB_REPOSITORY_ID": rid,
                                             "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_REF": "refs/heads/main"})
                self.assertEqual(result.returncode == 0, expected)
        for job in ("build-frontend", "build-binaries", "release"):
            config = RELEASE["jobs"][job]
            self.assertIn("prepare", config["needs"])
            self.assertNotIn("if", config)
            self.assertEqual(config["steps"][0]["with"]["ref"], "${{ needs.prepare.outputs.sha }}")

    def test_manual_targets_must_be_pinned_to_main_history(self):
        prepare = RELEASE["jobs"]["prepare"]
        self.assertEqual(prepare["outputs"]["sha"], "${{ steps.trusted.outputs.sha }}")
        steps = prepare["steps"]
        guard = next(s for s in steps if s.get("id") == "trusted")
        self.assertEqual(steps[1]["with"]["fetch-depth"], 0)
        self.assertEqual(steps[1]["with"]["ref"], "${{ github.sha }}")
        self.assertEqual(steps[2], guard)
        checkouts = [x["with"]["ref"] for x in steps if x.get("uses", "").startswith("actions/checkout@")]
        self.assertEqual(checkouts, ["${{ github.sha }}", "${{ steps.trusted.outputs.sha }}"])
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        env = {"PATH": os.environ["PATH"], "HOME": os.environ["HOME"], "GIT_ALLOW_PROTOCOL": "",
               "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "GITHUB_OUTPUT": str(folder / "out")}

        def git(*args):
            return subprocess.check_output(["git", "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
                                            *args], env=env, cwd=folder, text=True).strip()

        git("init", "-q", "-b", "main")
        git("commit", "--allow-empty", "-qm", "release")
        tag = git("rev-parse", "HEAD")
        git("tag", "-a", "v1.0.0", "-m", "release")
        git("commit", "--allow-empty", "-qm", "reviewed")
        main = git("rev-parse", "HEAD")
        git("update-ref", "refs/remotes/origin/main", main)
        git("switch", "-qc", "unreviewed")
        git("commit", "--allow-empty", "-qm", "outside")
        other = git("rev-parse", "HEAD")
        git("tag", "v2.0.0")
        for ref, sha, target, dry, expected in [
            ("heads/main", main, "main", True, main), ("heads/main", main, tag, True, tag),
            ("heads/main", main, "v1.0.0", False, tag), ("tags/v1.0.0", tag, "v1.0.0", False, tag),
            ("heads/main", main, "unreviewed", True, None), ("heads/main", main, other, True, None),
            ("heads/main", main, "v2.0.0", False, None), ("heads/main", main, "main", False, None),
            ("tags/v2.0.0", other, "v2.0.0", False, None), ("tags/v1.0.0", main, "v1.0.0", True, None),
        ]:
            with self.subTest(ref=ref, target=target):
                (folder / "out").write_text("")
                result = subprocess.run(["/bin/bash", "-c", guard["run"]], cwd=folder, capture_output=True,
                                        timeout=5, env=env | {"GITHUB_SHA": sha, "GITHUB_REF": "refs/" + ref,
                                                             "REQUESTED_REF": target, "DRY_RUN": str(dry).lower()})
                self.assertEqual(result.returncode == 0, expected is not None, result.stderr)
                self.assertEqual((folder / "out").read_text(), f"sha={expected}\n" if expected else "")
