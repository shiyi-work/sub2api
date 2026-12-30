"""Offline transfer checks with an in-memory object store and no AWS SDK."""
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import transfer


class Credentials(unittest.TestCase):
    def test_no_fallback_to_long_lived_or_instance_credentials(self):
        with patch.dict(os.environ, clear=True, AWS_ACCESS_KEY_ID="fixture", AWS_SECRET_ACCESS_KEY="fixture"):
            with self.assertRaisesRegex(ValueError, "temporary AWS credentials"):
                transfer.client()


class Store:
    def __init__(self):
        self.objects = {}
        self.requests = []

    def upload_file(self, file, bucket, key, ExtraArgs):
        self.requests.append(("put", bucket, key))
        self.objects[key] = (Path(file).read_bytes(), ExtraArgs)

    def get_paginator(self, operation):
        assert operation == "list_objects_v2"
        return self

    def paginate(self, Bucket, Prefix):
        self.requests.append(("list", Bucket, Prefix))
        for key in self.objects:
            if key.startswith(Prefix):
                yield {"Contents": [{"Key": key}]}

    def head_object(self, Bucket, Key):
        self.requests.append(("head", Bucket, Key))
        return self.objects[Key][1]

    def download_file(self, bucket, key, file):
        self.requests.append(("get", bucket, key))
        Path(file).write_bytes(self.objects[key][0])


class Transfer(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.folder = Path(directory.name).resolve()
        self.workspace = self.folder / "workspace"
        self.root = self.workspace / "sub2api"
        self.source = self.root / "backend/internal/web/dist"
        self.source.mkdir(parents=True)
        (self.root / ".goreleaser.yaml").touch()
        self.dest = self.folder / "output"
        self.prefix = "sub2api/v1/1503367311/123/"
        self.store = Store()
        self.client = self.enterContext(patch.object(transfer, "client", return_value=self.store))
        context = patch.dict(os.environ, clear=True, PATH=os.environ["PATH"], HOME=os.environ["HOME"],
                             GITHUB_OUTPUT=str(self.folder / "outputs"),
                             GITHUB_WORKSPACE=str(self.workspace), RUNNER_TEMP=str(self.folder),
                             GITHUB_REPOSITORY="shiyi-work/sub2api", GITHUB_REPOSITORY_ID="1503367311",
                             GITHUB_RUN_ID="123", ARTIFACT_BUCKET="shiyi-work-repos-apse1",
                             ARTIFACT_REGION="ap-southeast-1",
                             GITHUB_SHA="a" * 40, GITHUB_RUN_ATTEMPT="1",
                             ARTIFACT_DAYS="7", ARTIFACT_LEVEL="0", ARTIFACT_MISSING="error",
                             ARTIFACT_NAME="frontend-dist", ARTIFACT_MERGE="false",
                             ARTIFACT_PATTERN="", ARTIFACT_ID="",
                             ARTIFACT_PATH=str(self.source))
        context.start()
        self.addCleanup(context.stop)

    def send(self):
        os.environ["ARTIFACT_OP"] = "upload"
        transfer.main()

    def receive(self):
        os.environ.update(ARTIFACT_OP="download", ARTIFACT_PATH=str(self.dest))
        transfer.main()

    def test_exact_retry_and_retention(self):
        (self.source / "index.html").write_bytes(b"ok")
        (self.source / ".hidden").write_bytes(b"ignore")
        self.send()
        key = self.prefix + "1/frontend-dist.zip"
        self.assertEqual((self.folder / "outputs").read_text(), "artifact-id=" + key + "\n")
        self.assertEqual(self.store.objects[key][1]["Tagging"], "retention=7")
        self.assertEqual(self.store.objects[key][1]["ChecksumAlgorithm"], "SHA256")
        self.assertEqual(self.store.objects[key][1]["ServerSideEncryption"], "AES256")
        os.environ.update(GITHUB_RUN_ATTEMPT="2", ARTIFACT_NAME="", ARTIFACT_ID=key)
        self.receive()
        self.assertEqual((self.dest / "index.html").read_bytes(), b"ok")
        self.assertFalse((self.dest / ".hidden").exists())
        bucket = "shiyi-work-repos-apse1"
        self.assertEqual(self.store.requests, [("put", bucket, key), ("list", bucket, self.prefix),
                                               ("head", bucket, key), ("get", bucket, key)])

    def test_scope_and_retry(self):
        objects = ["sub2api/v1/11/123/1/frontend-dist.zip", "sub2api/v1/1503367311/124/1/frontend-dist.zip",
                   self.prefix + "1/release-tooling.zip", self.prefix + "1/version-file.zip"]
        objects.extend(self.prefix + f"{attempt}/frontend-dist.zip" for attempt in (3, 1, 2))
        actual = transfer.select(objects, self.prefix, 2, "frontend-dist", "", "")
        self.assertEqual(actual["frontend-dist"], self.prefix + "2/frontend-dist.zip")
        with self.assertRaises(FileNotFoundError):
            transfer.select(objects, self.prefix, 2, "", "", objects[0])

    def test_glob_and_merge(self):
        for arch in ("amd64", "arm64"):
            self.binary("linux", arch)
            self.send()
        os.environ.update(ARTIFACT_NAME="", ARTIFACT_PATTERN="release-binary-*", ARTIFACT_MERGE="true")
        self.receive()
        self.assertEqual(sorted(f.name for f in self.dest.iterdir()), [
            "manifest-linux-amd64.json", "manifest-linux-arm64.json",
            "sub2api_1.2.3-rc.1_linux_amd64.tar.gz", "sub2api_1.2.3-rc.1_linux_arm64.tar.gz"])

    def test_missing_and_mismatch(self):
        with self.assertRaises(FileNotFoundError):
            self.send()
        (self.source / "index.html").write_text("fixture")
        self.send()
        meta = next(iter(self.store.objects.values()))[1]["Metadata"]
        for key in ("sha256", "revision"):
            with patch.dict(meta, {key: "bad"}), self.assertRaises(ValueError):
                self.receive()
            self.assertFalse(self.dest.exists())

    def test_reject_paths(self):
        for name in ("../x", "/x", "x/../y", "x\\y", "c:bad"):
            with self.assertRaises(ValueError):
                transfer.member_parts(name)
            archive = self.folder / "bad.zip"
            with zipfile.ZipFile(archive, "w") as z:
                z.writestr(name, "fixture")
            with self.assertRaises(ValueError):
                transfer.extract(archive, self.dest, set(), "frontend-dist")

    def test_glob_roots_and_metadata(self):
        for name in ("a.txt", "b.txt", "ignore.log"):
            (self.source / name).write_text("ok")
        self.assertEqual([r for _, r in transfer.files(str(self.source / "*.txt"))], ["a.txt", "b.txt"])
        (self.source / "index.html").write_text("ok")
        os.environ["ARTIFACT_PATH"] = str(self.source / "*.html")
        self.send()
        record = next(iter(self.store.objects.values()))[1]
        del record["Metadata"]
        with self.assertRaisesRegex(ValueError, "metadata"):
            self.receive()
        with zipfile.ZipFile(io.BytesIO(next(iter(self.store.objects.values()))[0])) as z:
            self.assertEqual(z.namelist(), ["index.html"])

    def test_regular_files_only(self):
        for name in ("dir/", "non:portable", "dir/../file"):
            with self.assertRaises(ValueError):
                transfer.member_parts(name)
        if os.name != "nt":
            (self.source / "link").symlink_to(self.folder, target_is_directory=True)
            with self.assertRaises(ValueError):
                self.send()

    def test_both_writes_are_conditional(self):
        from unittest.mock import Mock
        client = Mock()
        transfer.protect_writes(client)
        operations = set()
        for registration in client.meta.events.register.call_args_list:
            event, handler = registration.args
            params = {}
            handler(params)
            self.assertEqual(params["IfNoneMatch"], "*")
            operations.add(event.rsplit(".", 1)[-1])
        self.assertEqual(operations, {"PutObject", "CompleteMultipartUpload"})

    def test_common_directory_root(self):
        other = self.folder / "other"
        other.mkdir()
        for base in (self.source, other):
            (base / "same").write_text(base.name)
        self.assertEqual([name for _, name in transfer.files(str(self.source))], ["same"])
        paths = f"{self.source}\n{other}"
        self.assertEqual(sorted(name for _, name in transfer.files(paths)),
                         ["other/same", "workspace/sub2api/backend/internal/web/dist/same"])

    def test_nonportable_input_is_rejected_before_upload(self):
        if os.name == "nt":
            self.skipTest("Windows rejects these filenames")
        for name in ("report:latest", "report\\data"):
            path = self.source / name
            path.write_bytes(b"test")
            with self.assertRaises(ValueError):
                self.send()
            self.assertFalse(self.store.objects)
            path.unlink()

    def test_retention_tags_and_corrupt_object(self):
        (self.source / "index.html").write_bytes(b"ok")
        for days in (1, 3, 7, 14, 30, 90):
            os.environ.update(GITHUB_RUN_ATTEMPT=str(days), ARTIFACT_DAYS=str(days))
            self.send()
            key = self.prefix + f"{days}/frontend-dist.zip"
            meta = self.store.objects[key][1]
            self.assertEqual(meta["Tagging"], f"retention={days}")
        self.store.objects[key] = (b"corrupted", meta)
        with self.assertRaisesRegex(ValueError, "checksum"):
            self.receive()
        self.assertFalse(self.dest.exists())

    def binary(self, goos="linux", arch="amd64", extra=None, sha="b" * 40):
        output = self.root / "matrix-output"
        output.mkdir(exist_ok=True)
        for path in output.iterdir():
            path.unlink()
        version = "1.2.3-rc.1"
        os.environ.update(ARTIFACT_PATH=str(output), ARTIFACT_NAME=f"release-binary-{goos}-{arch}",
                          RELEASE_VERSION=version, RELEASE_SHA=sha)
        suffix = "zip" if goos == "windows" else "tar.gz"
        archive = output / f"sub2api_{version}_{goos}_{arch}.{suffix}"
        if goos == "windows":
            with zipfile.ZipFile(archive, "w") as z:
                z.writestr("sub2api.exe", b"fixture")
                for path, data in (extra or {}).items():
                    z.writestr(path, data)
        else:
            with tarfile.open(archive, "w:gz") as tar:
                for path, data in ({"sub2api": b"fixture"} | (extra or {})).items():
                    entry = tarfile.TarInfo(path)
                    entry.size = len(data)
                    tar.addfile(entry, io.BytesIO(data))
        manifest = {"version": version, "sha": sha, "target": {"goos": goos, "goarch": arch},
                    "archive": archive.name, "sha256": transfer.digest(archive)}
        (output / f"manifest-{goos}-{arch}.json").write_text(json.dumps(manifest))
        return archive

    def test_context_rejected_before_client(self):
        for key, value in [
            ("GITHUB_REPOSITORY", "shiyi-log/sub2api"), ("GITHUB_REPOSITORY_ID", "42"),
            ("ARTIFACT_BUCKET", "old-bucket"), ("ARTIFACT_REGION", "other"),
            ("GITHUB_RUN_ID", "123/../other"), ("GITHUB_RUN_ID", ""), ("GITHUB_RUN_ATTEMPT", "0"),
            ("GITHUB_RUN_ATTEMPT", "../1"), ("GITHUB_RUN_ID", "１２３"),
        ]:
            with self.subTest(key=key, value=value), patch.dict(os.environ, {key: value}):
                with self.assertRaises(ValueError):
                    self.send()
        self.client.assert_not_called()

    def test_foreign_and_future_ids_do_not_list_or_download(self):
        for prefix in ("other/v1/1503367311/123/1", "v1/1503367311/123/1", "sub2api2/v1/1503367311/123/1",
                       "Sub2api/v1/1503367311/123/1", "sub2api/v1/42/123/1", "sub2api/v1/1503367311/124/1",
                       self.prefix + "2", self.prefix + "../1"):
            with self.subTest(prefix=prefix), self.assertRaises(FileNotFoundError):
                os.environ["ARTIFACT_ID"] = prefix + "/frontend-dist.zip"
                self.receive()
        self.client.assert_not_called()
        self.assertFalse(self.store.requests)

    def test_duplicate_check_lists_only_project_and_reports_run(self):
        project = "sub2api/v1/1503367311/"
        os.environ.update(ARTIFACT_OP="check-new", ARTIFACT_NAME="bundle.v1")
        for key in ("other/v1/1503367311/99/1/bundle.v1.zip", project + "12/nested/1/bundle.v1.zip",
                    project + "45/1/bundle-v1.zip"):
            self.store.objects[key] = None
        transfer.main()
        self.store.objects[project + "9876/2/bundle.v1.zip"] = None
        with self.assertRaisesRegex(RuntimeError, "run 9876$"):
            transfer.main()
        self.assertEqual(self.store.requests, [("list", "shiyi-work-repos-apse1", project)] * 2)

    def test_known_release_paths_and_legacy_root(self):
        (self.source / "assets").mkdir()
        for name in ("index.html", "logo.svg", "assets/app-hash.js", "assets/main.css", "assets/icon.svg"):
            (self.source / name).write_text("ok")
        self.send()
        os.environ.update(GITHUB_WORKSPACE=str(self.root), GITHUB_RUN_ATTEMPT="2")
        self.send()
        self.assertEqual(len(self.store.objects), 2)

    def test_no_upload_of_workflow_tools_or_version(self):
        tools = self.folder / "release-tools"
        tools.mkdir()
        names = ["release_matrix.py", "requirements-release.txt", "release-images.sh"]
        for name in names:
            (tools / name).write_text("ok")
        version = self.root / "backend/cmd/server/VERSION"
        version.parent.mkdir(parents=True)
        version.write_text("1.2.3\n")
        for label, path in [("release-tooling", str(tools)), ("version-file", str(version))]:
            with self.subTest(label=label), self.assertRaisesRegex(ValueError, "Unsupported release artifact"):
                os.environ.update(ARTIFACT_NAME=label, ARTIFACT_PATH=path)
                self.send()
        self.client.assert_not_called()

    def forged_object(self, label, members):
        # A matching hash and workflow revision prove neither provenance nor authority.
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            for member in members:
                z.writestr(member, "fixture")
        data = buf.getvalue()
        key = self.prefix + f"1/{label}.zip"
        metadata = {"sha256": hashlib.sha256(data).hexdigest(), "revision": os.environ["GITHUB_SHA"]}
        self.store.objects[key] = data, {"Metadata": metadata}
        return key

    def test_forged_tools_and_version_rejected_for_all_selectors(self):
        self.forged_object("frontend-dist", ["index.html"])
        os.environ.update(GITHUB_RUN_ATTEMPT="2", ARTIFACT_NAME="")
        tools = ["release_matrix.py", "requirements-release.txt", "release-images.sh"]
        for label, members in [("release-tooling", tools), ("version-file", ["VERSION"])]:
            key = self.forged_object(label, members)
            for selector in [{"ARTIFACT_NAME": label}, {"ARTIFACT_ID": key}, {"ARTIFACT_PATTERN": "*"}]:
                with self.subTest(label=label, selector=selector), patch.dict(os.environ, selector):
                    with self.assertRaisesRegex(ValueError, "Unsupported release artifact"):
                        self.receive()
                    self.assertFalse(self.dest.exists())
            del self.store.objects[key]
        # Only the wildcard selectors require a listing. No object is read, even on retry.
        self.assertEqual(self.store.requests, [("list", transfer.BUCKET, self.prefix)] * 2)

    def test_forged_tools_inside_allowed_label_rejected_before_extraction(self):
        os.environ.update(RELEASE_VERSION="1.2.3", DRY_RUN="true")
        for label, members in [
            ("frontend-dist", ["index.html"]),
            ("release-binary-linux-amd64", ["manifest-linux-amd64.json", "sub2api_1.2.3_linux_amd64.tar.gz"]),
            ("release-dry-run-report", ["metadata.json", "artifacts.json", "checksums.txt"]),
        ]:
            os.environ["ARTIFACT_NAME"] = label
            for member in ("release_matrix.py", "requirements-release.txt", "release-images.sh", "VERSION"):
                self.forged_object(label, members + [member])
                with self.subTest(label=label, member=member), self.assertRaisesRegex(ValueError, "Unexpected artifact"):
                    self.receive()
                self.assertFalse(self.dest.exists())

    def test_dry_run_metadata_including_simple_mode(self):
        output = self.root / "dist"
        output.mkdir()
        for name in ("metadata.json", "artifacts.json"):
            (output / name).write_text("{}")
        os.environ.update(ARTIFACT_NAME="release-dry-run-report", ARTIFACT_PATH=str(output))
        with self.assertRaises(ValueError):
            self.send()
        os.environ.update(DRY_RUN="true", SIMPLE_RELEASE="false")
        with self.assertRaises(ValueError):
            self.send()
        self.assertFalse(self.store.requests)
        os.environ["SIMPLE_RELEASE"] = "true"
        self.send()
        (output / "checksums.txt").write_text("fixture")
        os.environ.update(SIMPLE_RELEASE="false", GITHUB_RUN_ATTEMPT="2")
        self.send()
        self.assertEqual(len(self.store.objects), 2)

    def test_oversize_artifact_rejected_without_listing_bucket(self):
        (self.source / "index.html").write_bytes(b"fixture")
        with patch.object(transfer, "SHARED_PLAN_BYTES", 1), self.assertRaisesRegex(ValueError, "shared"):
            self.send()
        self.assertFalse(self.store.requests)

    def test_reject_unexpected_uploads(self):
        (self.source / "index.html").write_bytes(b"ok")
        for name in ("config.yaml", "debug.log", "private.pem", "config.json", "app.js.map"):
            path = self.source / name
            path.touch()
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.send()
            path.unlink()
        other = self.folder / "other"
        other.mkdir()
        (other / "index.html").write_text("ok")
        with patch.dict(os.environ, ARTIFACT_PATH=str(other)), self.assertRaises(ValueError):
            self.send()
        with patch.dict(os.environ, ARTIFACT_NAME="unknown"), self.assertRaises(ValueError):
            self.send()
        # Marker split across two reads, with no real key data.
        (self.source / "index.html").write_bytes(b"x" * (1024 * 1024 - 9) + b"-----BEGIN " + b"PRIVATE KEY-----")
        with self.assertRaisesRegex(ValueError, "credential"):
            self.send()
        self.assertFalse(self.store.requests)

    def template_commit(self):
        (self.root / "deploy").mkdir()
        template = "deploy/config.example.yaml"
        (self.root / template).write_bytes(b"sample")

        def git(*args):
            return subprocess.check_output(["git", *args], cwd=self.workspace, text=True,
                                           env={"PATH": os.environ["PATH"], "HOME": os.environ["HOME"],
                                                "GIT_CONFIG_NOSYSTEM": "1",
                                                "GIT_CONFIG_GLOBAL": os.devnull, "GIT_ALLOW_PROTOCOL": ""}).strip()

        git("init", "-q")
        git("add", "sub2api/" + template)
        git("-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-qm", "sample")
        return git("rev-parse", "HEAD")

    def test_archive_layouts_and_template_provenance(self):
        sha = self.template_commit()
        for goos, arch in (("darwin", "amd64"), ("darwin", "arm64"), ("windows", "amd64")):
            self.binary(goos, arch, {"deploy/config.example.yaml": b"sample"}, sha=sha)
            self.send()
        self.assertEqual(len(self.store.objects), 3)

    def test_modified_template_and_untracked_build_files_are_rejected(self):
        sha = self.template_commit()
        for name in ("deploy/config.example.yaml", "deploy/notes.md", "deploy/hooks.sh"):
            (self.root / name).write_bytes(b"modified")
            self.binary(extra={name: b"modified"}, sha=sha)
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "changed template"):
                self.send()
        self.assertFalse(self.store.requests)

    def test_reject_unverified_bundles_before_transfer(self):
        for goos in ("linux", "windows"):
            for name in ("deploy/config.yaml", "deploy/.env", "deploy/errors.log", "deploy/data.zip",
                         "deploy/config.example.yaml"):
                with self.subTest(goos=goos, name=name), self.assertRaises(ValueError):
                    self.binary(goos, extra={name: b"unapproved"})
                    self.send()
        archive = self.binary()
        archive.write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "checksum"):
            self.send()
        self.binary()
        os.environ["RELEASE_SHA"] = "c" * 40
        with self.assertRaisesRegex(ValueError, "manifest"):
            self.send()
        self.assertFalse(self.store.requests)
