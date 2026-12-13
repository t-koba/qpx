#!/usr/bin/env python3
"""Package Cargo release binaries and verify individual or staged release assets."""

import argparse
import hashlib
import http.client
import os
import shutil
import socket
import subprocess
import tarfile
import tempfile
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from time import monotonic, sleep


DOCS = ("README.md", "LICENSE")
NOTICES = "THIRDPARTY.md"
SAMPLE = "config/usecases/01-getting-started/forward-minimal.yaml"
# The publisher expects every matrix target, not just the artifacts it received.
RELEASE_TARGETS = (
    "x86_64-unknown-linux-gnu",
    "x86_64-unknown-linux-musl",
    "aarch64-unknown-linux-musl",
    "aarch64-apple-darwin",
    "x86_64-apple-darwin",
    "x86_64-pc-windows-msvc",
)


def release_binaries(target):
    suffix = ".exe" if "-pc-windows-" in target else ""
    return [name + suffix for name in ("qpxd", "qpxr", "qpxc", "qpxf")]


def asset_path(repo, target):
    extension = "zip" if "-pc-windows-" in target else "tar.gz"
    return repo / f"qpx-{target}.{extension}"


def checksum_path(asset):
    return asset.with_name(asset.name + ".sha256")


def checksum_line(asset):
    with asset.open("rb") as stream:
        checksum = hashlib.file_digest(stream, "sha256").hexdigest()
    return f"{checksum}  {asset.name}\n".encode("ascii")


def verify_checksum(asset):
    sidecar = checksum_path(asset)
    if sidecar.read_bytes() != checksum_line(asset):
        raise ValueError(f"checksum mismatch: {sidecar.name}")


def package(repo, target):
    asset = asset_path(repo, target)
    root = f"qpx-{target}"
    with tempfile.TemporaryDirectory() as staging:
        directory = Path(staging) / root
        directory.mkdir()
        build = repo / "target" / target / "release"
        for index, binary in enumerate(release_binaries(target)):
            path = build / binary
            if index and not path.is_file():
                continue
            shutil.copy2(path, directory)
        for name in DOCS:
            shutil.copy2(repo / name, directory)
        shutil.copytree(repo / "config", directory / "config")
        with (directory / NOTICES).open("wb") as notices:
            subprocess.run(
                ["cargo", "about", "generate", "--fail", "--config", "about.toml",
                 "--workspace", "--locked", "licenses/about.hbs"],
                cwd=repo, stdout=notices, check=True,
            )
        archive_format = "zip" if asset.suffix == ".zip" else "gztar"
        shutil.make_archive(str(repo / root), archive_format, staging, root)

    sidecar = checksum_path(asset)
    sidecar.write_bytes(checksum_line(asset))
    if github_env := os.environ.get("GITHUB_ENV"):
        with open(github_env, "a", encoding="utf-8", newline="\n") as env:
            env.write(f"ASSET={asset.name}\nASSET_SHA256={sidecar.name}\n")
    print(f"Packaged {asset.name} and {sidecar.name}")


def verify_layout(archive, repo, target):
    root = f"qpx-{target}"
    binary_names = release_binaries(target)
    binary_paths = {f"{root}/{name}" for name in binary_names}
    required_binary = f"{root}/{binary_names[0]}"
    # Companion tools are optional; infer their presence from the archive, not local build output.
    optional_binaries = binary_paths - {required_binary}
    files = {required_binary} | {
        f"{root}/{name}" for name in (*DOCS, NOTICES, SAMPLE)
    }
    expected = {root: "dir", f"{root}/config": "dir"}
    expected.update({
        f"{root}/{path.relative_to(repo).as_posix()}": "dir" if path.is_dir() else "file"
        for path in (repo / "config").rglob("*")
    })
    expected.update(dict.fromkeys(files, "file"))
    if isinstance(archive, zipfile.ZipFile):
        members = (
            (entry.filename.removesuffix("/"), "dir" if entry.is_dir() else "file", True)
            for entry in archive.infolist()
        )
    else:
        members = (
            (entry.name, "dir" if entry.isdir() else "file" if entry.isfile() else "special",
             entry.mode & 0o100)
            for entry in archive
        )

    for name, kind, executable in members:
        if name in optional_binaries:
            if kind != "file":
                raise ValueError(f"unexpected archive entry: {name} ({kind})")
            optional_binaries.remove(name)
        elif expected.pop(name, None) != kind:
            raise ValueError(f"unexpected archive entry: {name} ({kind})")
        if name in binary_paths and not executable:
            raise ValueError(f"bundled binary is not executable: {name}")
    if expected:
        raise ValueError(f"missing archive entries: {', '.join(sorted(expected))}")


def smoke_test(directory, target):
    binary = directory / release_binaries(target)[0]
    env = {**os.environ, "QPX_STATE_DIR": (directory / "smoke-state").as_posix()}
    subprocess.run([binary, "check", "--config", SAMPLE], cwd=directory, env=env,
                   check=True, timeout=30)

    path = "/release-preflight"
    body = b"qpx release preflight\n"

    class Origin(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path != path:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    # Ensure the sample's fixed loopback port belongs to this test, not another listener.
    loopback = "127.0.0.1"
    port = 18080
    with socket.create_server((loopback, port)):
        pass
    with ThreadingHTTPServer((loopback, 0), Origin) as origin, tempfile.TemporaryFile() as log:
        thread = Thread(target=origin.serve_forever, kwargs={"poll_interval": 0.1})
        thread.start()
        try:
            authority = f"{loopback}:{origin.server_port}"
            with subprocess.Popen([binary, "run", "--config", SAMPLE], cwd=directory,
                                  env=env, stdout=log, stderr=subprocess.STDOUT) as proxy:
                client = http.client.HTTPConnection(loopback, port, timeout=5)
                try:
                    deadline = monotonic() + 15
                    while proxy.poll() is None and monotonic() < deadline:
                        try:
                            client.connect()
                            break
                        except ConnectionRefusedError:
                            sleep(0.1)
                    else:
                        raise RuntimeError(f"bundled qpxd did not start on {loopback}:{port}")
                    client.request("GET", f"http://{authority}{path}",
                                   headers={"Host": authority, "Connection": "close"})
                    response = client.getresponse()
                    if response.status != 200 or response.read(len(body) + 1) != body:
                        raise RuntimeError(f"unexpected response through bundled qpxd: HTTP {response.status}")
                finally:
                    client.close()
                    proxy.kill()
        except Exception:
            log.seek(0)
            print(log.read().decode(errors="replace"), end="", flush=True)
            raise
        finally:
            origin.shutdown()
            thread.join()
    print("Bundled forward-minimal.yaml passed qpxd check and an HTTP/1 proxy request")


def verify(repo, target, smoke=False):
    asset = asset_path(repo, target)
    verify_checksum(asset)
    with (zipfile.ZipFile(asset) if asset.suffix == ".zip" else tarfile.open(asset, "r:gz")) as archive:
        verify_layout(archive, repo, target)
        print(f"Verified checksum and layout of {asset.name}")
        if smoke:
            with tempfile.TemporaryDirectory() as extraction:
                archive.extractall(extraction)
                smoke_test(Path(extraction) / f"qpx-{target}", target)


def verify_set(directory):
    assets = [asset_path(directory, target) for target in RELEASE_TARGETS]
    expected = set(assets) | {checksum_path(asset) for asset in assets}
    entries = set(directory.iterdir())
    missing = expected - entries
    unexpected = entries - expected
    non_files = {path for path in expected & entries if path.is_symlink() or not path.is_file()}
    if missing or unexpected or non_files:
        details = "; ".join(
            f"{label}: {', '.join(sorted(path.name for path in paths))}"
            for label, paths in (("missing", missing), ("unexpected", unexpected),
                                 ("not regular files", non_files))
            if paths
        )
        raise ValueError(f"invalid release asset set: {details}")
    for asset in assets:
        verify_checksum(asset)
    print(f"Verified {len(assets)} release archives and their SHA-256 sidecars")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("package").add_argument("target")
    preflight = commands.add_parser("verify")
    preflight.add_argument("target")
    preflight.add_argument("--smoke", action="store_true", help="run the archive on a native host")
    commands.add_parser("verify-set").add_argument("directory", type=Path)
    args = parser.parse_args()
    if args.command == "package":
        package(Path.cwd(), args.target)
    elif args.command == "verify-set":
        verify_set(args.directory)
    else:
        verify(Path.cwd(), args.target, args.smoke)


if __name__ == "__main__":
    main()
