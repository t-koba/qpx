#!/usr/bin/env python3
"""Release archive fixtures; no Rust builds or network services required."""

import hashlib
import os
import re
import shutil
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

import release_archive


SAMPLE = "config/usecases/01-getting-started/forward-minimal.yaml"
LINUX = "aarch64-unknown-linux-musl"
WINDOWS = "x86_64-pc-windows-msvc"


class ReleaseArchiveTest(unittest.TestCase):
    def setUp(self):
        self.repo = Path(self.enterContext(tempfile.TemporaryDirectory()))
        profile = self.repo / SAMPLE
        profile.parent.mkdir(parents=True)
        profile.write_bytes(b"sample")
        (self.repo / "config/example.yaml").write_bytes(b"example")
        for doc in ("README.md", "LICENSE"):
            (self.repo / doc).write_text(doc, encoding="utf-8")
        self.env_file = self.repo / "github-env"

    def package(self, target, suffix, extension, companions=True):
        build = self.repo / "target" / target / "release"
        build.mkdir(parents=True)
        names = ("qpxd", "qpxr", "qpxc", "qpxf") if companions else ("qpxd",)
        for name in names:
            binary = build / (name + suffix)
            binary.write_bytes(f"{name} fixture".encode("ascii"))
            binary.chmod(0o755)

        def generate_notices(command, *, cwd, stdout, check):
            self.assertEqual(cwd, self.repo)
            self.assertTrue(check)
            self.assertEqual(command, ["cargo", "about", "generate", "--fail", "--config", "about.toml",
                                       "--workspace", "--locked", "licenses/about.hbs"])
            stdout.write(b"licenses")

        with patch.dict(os.environ, {"GITHUB_ENV": str(self.env_file)}), \
                patch.object(release_archive.subprocess, "run", side_effect=generate_notices) as run:
            release_archive.package(self.repo, target)
            run.assert_called_once()
        asset = self.repo / f"qpx-{target}.{extension}"
        sidecar = self.repo / (asset.name + ".sha256")
        return asset, sidecar

    def test_archive_formats_and_preflight_modes(self):
        for target, suffix, extension in [(LINUX, "", "tar.gz"), (WINDOWS, ".exe", "zip")]:
            with self.subTest(target=target):
                self.env_file.unlink(missing_ok=True)
                asset, sidecar = self.package(target, suffix, extension)
                checksum = hashlib.sha256(asset.read_bytes()).hexdigest()
                self.assertEqual(sidecar.read_bytes(), f"{checksum}  {asset.name}\n".encode("ascii"))
                self.assertEqual(self.env_file.read_text(encoding="utf-8"),
                                 f"ASSET={asset.name}\nASSET_SHA256={sidecar.name}\n")
                # Layout-only preflight must not extract or execute either format.
                archive_type = tarfile.TarFile if extension == "tar.gz" else zipfile.ZipFile
                with patch.object(archive_type, "extractall") as extract, \
                        patch.object(release_archive, "smoke_test") as smoke:
                    release_archive.verify(self.repo, target)
                    extract.assert_not_called()
                    smoke.assert_not_called()

                def check_extracted(directory, actual_target):
                    self.assertEqual(actual_target, target)
                    self.assertEqual((directory / ("qpxd" + suffix)).read_bytes(), b"qpxd fixture")
                    self.assertEqual((directory / SAMPLE).read_bytes(), b"sample")
                    self.assertEqual((directory / "THIRDPARTY.md").read_bytes(), b"licenses")

                with patch.object(release_archive, "smoke_test", side_effect=check_extracted) as smoke:
                    release_archive.verify(self.repo, target, smoke=True)
                    smoke.assert_called_once()

    def test_layout_verification_does_not_require_build_tree(self):
        self.package(LINUX, "", "tar.gz", companions=True)
        shutil.rmtree(self.repo / "target")
        release_archive.verify(self.repo, LINUX)

    def test_companion_tools_are_optional(self):
        asset, _ = self.package(LINUX, "", "tar.gz", companions=False)
        release_archive.verify(self.repo, LINUX)
        with tarfile.open(asset, "r:gz") as archive:
            names = {member.name for member in archive}
        self.assertIn(f"qpx-{LINUX}/qpxd", names)
        self.assertNotIn(f"qpx-{LINUX}/qpxr", names)
        self.assertNotIn(f"qpx-{LINUX}/qpxc", names)
        self.assertNotIn(f"qpx-{LINUX}/qpxf", names)

    def test_checksum_rejects_changed_archive(self):
        asset, _ = self.package(LINUX, "", "tar.gz")
        with asset.open("ab") as stream:
            stream.write(b"corruption")
        with self.assertRaisesRegex(ValueError, "checksum mismatch"):
            release_archive.verify(self.repo, LINUX)

    def test_verify_set_requires_every_expected_archive_and_sidecar(self):
        staging = self.repo / "release-assets"
        staging.mkdir()
        for target in release_archive.RELEASE_TARGETS:
            asset = release_archive.asset_path(staging, target)
            body = target.encode("ascii")
            asset.write_bytes(body)
            checksum = hashlib.sha256(body).hexdigest()
            (staging / (asset.name + ".sha256")).write_bytes(
                f"{checksum}  {asset.name}\n".encode("ascii")
            )
        release_archive.verify_set(staging)

        archive = staging / f"qpx-{WINDOWS}.zip"
        sidecar = staging / (archive.name + ".sha256")
        for missing, replacement in ((archive, "qpx-other.zip"),
                                     (sidecar, "qpx-other.zip.sha256")):
            with self.subTest(missing=missing.name):
                extra = missing.rename(staging / replacement)
                error = rf"missing: {re.escape(missing.name)}; unexpected: {re.escape(extra.name)}"
                with self.assertRaisesRegex(ValueError, error):
                    release_archive.verify_set(staging)
                extra.rename(missing)

        archive.write_bytes(b"corruption")
        with self.assertRaisesRegex(ValueError, "checksum mismatch"):
            release_archive.verify_set(staging)

    def test_release_targets_match_release_workflow_matrix(self):
        workflow = Path(__file__).resolve().parent.parent / ".github/workflows/release.yml"
        text = workflow.read_text(encoding="utf-8")
        start = text.index("\n  build:\n")
        following = text.index("\n  smoke_arm64:", start)
        block = text[start:following]
        matrix_targets = set(re.findall(r"-\s*target:\s*(\S+)", block))
        self.assertTrue(matrix_targets, "no build matrix targets found in release.yml")
        self.assertEqual(matrix_targets, set(release_archive.RELEASE_TARGETS))

    def test_tag_release_uses_the_archives_built_by_the_release_pipeline(self):
        root = Path(__file__).resolve().parent.parent
        preflight = (root / ".github/workflows/release-preflight.yml").read_text(encoding="utf-8")
        archive_start = preflight.index("\n  release_target_preflight:\n")
        alternate_start = preflight.index("\n  release_alternate_feature_preflight:\n", archive_start)
        archive_job = preflight[archive_start:alternate_start]
        self.assertIn("github.event_name == 'workflow_dispatch'", archive_job)
        self.assertIn("github.event_name != 'release'", archive_job)
        self.assertIn("!startsWith(github.ref, 'refs/tags/')", archive_job)

        alternate_end = preflight.index("\n  release_target_preflight_arm64_smoke:", alternate_start)
        alternate_job = preflight[alternate_start:alternate_end]
        self.assertIn("aarch64-apple-darwin", alternate_job)
        self.assertIn("x86_64-pc-windows-msvc", alternate_job)
        self.assertIn('QPXD_SAMPLE_NATIVE_FEATURES: auth-basic', alternate_job)

        ci = (root / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        gate_start = ci.index("\n  http_rfc_compliance:\n")
        gate = ci[gate_start:]
        self.assertIn("- release_target_preflight", gate)

        release = (root / ".github/workflows/release.yml").read_text(encoding="utf-8")
        self.assertIn("Require RFC release gate success for this commit", release)
        self.assertIn("check_name='HTTP RFC compliance release gate'", release)
        self.assertIn("needs: [build, smoke_arm64, smoke_tagged_archives]", release)
        self.assertIn("release_archive.py verify-set release-assets", release)
        self.assertIn("subject-path: release-assets/qpx-*", release)

    def test_layout_rejects_archive_missing_sample_even_with_valid_checksum(self):
        asset, sidecar = self.package(WINDOWS, ".exe", "zip")
        original = asset.with_name("original.zip")
        asset.rename(original)
        with zipfile.ZipFile(original) as source, zipfile.ZipFile(asset, "w") as incomplete:
            for entry in source.infolist():
                if entry.filename != f"qpx-{WINDOWS}/{SAMPLE}":
                    incomplete.writestr(entry, source.read(entry))
        checksum = hashlib.sha256(asset.read_bytes()).hexdigest()
        sidecar.write_text(f"{checksum}  {asset.name}\n", encoding="ascii")
        with self.assertRaisesRegex(ValueError, "missing archive entries: .*forward-minimal.yaml"):
            release_archive.verify(self.repo, WINDOWS)


if __name__ == "__main__":
    unittest.main()
