"""Package the pinned Linux Web Inspection runtime for the Engine bundle loader."""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import tarfile
import tempfile


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def assemble(args):
    if not re.fullmatch(r"[a-z0-9_-][a-z0-9_.-]{0,63}", args.bundle_id):
        raise ValueError("Invalid bundle id")
    parent = args.output.resolve(strict=True)
    dest = parent / args.bundle_id
    if os.path.lexists(dest):
        raise FileExistsError(dest)
    lock = json.loads(Path(__file__).with_name("upstream-lock.json").read_text())
    crs = next(item for item in lock["components"] if item["component"] == "crs")
    squid = args.squid_build
    if not args.crs.is_file() or digest(args.crs) != crs["sha256"]:
        raise ValueError("CRS archive differs from the pinned release")
    binary = squid / "src/squid"
    section = subprocess.check_output(["readelf", "-p", ".sentinel.web", binary])
    if b"sentinel-web-ssl-bump-v1" not in section:
        raise ValueError("Missing protected Squid connector")
    needed = subprocess.check_output(["readelf", "-d", args.worker])
    if b"(NEEDED)" not in needed or b"[libmodsecurity.so.3]" not in needed:
        raise ValueError("Worker must be the Linux CGO modsecurity build")
    for elf in (binary, args.worker, args.library):
        dynamic = subprocess.check_output(["readelf", "-d", elf])
        for path in re.findall(rb"\((?:RUNPATH|RPATH)\).*?\[([^\]]*)\]", dynamic):
            if path != b"$ORIGIN":
                raise ValueError("Remove build-tree search paths before packaging " + elf.name)
    with tempfile.TemporaryDirectory(dir=parent, prefix=".web-package-") as tmp:
        stage = Path(tmp) / args.bundle_id
        stage.mkdir(mode=0o755)
        records = []

        def add(stream, name, kind):
            target = stage / name
            target.parent.mkdir(parents=True, exist_ok=True)
            size_limit = (128 if kind in ("BINARY", "LIBRARY") else 8) << 20
            length = 0
            sha = hashlib.sha256()
            with target.open("xb") as out:
                while chunk := stream.read(1 << 20):
                    length += len(chunk)
                    if length > size_limit:
                        raise ValueError("Oversize bundle file: " + name)
                    out.write(chunk)
                    sha.update(chunk)
            if not length:
                raise ValueError("Empty bundle file: " + name)
            target.chmod(0o555 if kind == "BINARY" else 0o444)
            records.append(dict(path=name, kind=kind, bytes=str(length), sha256=sha.hexdigest()))

        files = [
            (binary, "bin/squid", "BINARY"),
            (squid / "src/unlinkd", "squid/unlinkd", "BINARY"),
            (squid / "src/security/cert_generators/file/security_file_certgen",
             "squid/security_file_certgen", "BINARY"),
            (squid / "src/mime.conf.default", "squid/mime.conf", "CONFIG"),
            (args.worker, "bin/ngfw-web-worker", "BINARY"),
            (args.library, "lib/libmodsecurity.so.3", "LIBRARY"),
        ]
        if args.yajl:
            soname = subprocess.check_output(["readelf", "-d", args.yajl])
            if not re.search(rb"\(SONAME\).*\[libyajl\.so\.2\]", soname):
                raise ValueError("Expected the libyajl.so.2 runtime library")
            files.append((args.yajl, "lib/libyajl.so.2", "LIBRARY"))
        for icon in sorted((squid / "icons").rglob("*.png")):
            files.append((icon, "squid/icons/" + icon.relative_to(squid / "icons").as_posix(), "DATA"))
        for page in sorted((squid / "errors/templates").iterdir()):
            if page.is_file() and (page.name.startswith("ERR_") or page.name == "error-details.txt"):
                files.append((page, "squid/errors/" + page.name, "DATA"))
        for source, name, kind in files:
            with source.open("rb") as stream:
                add(stream, name, kind)
        with tarfile.open(args.crs, "r:gz") as archive:
            for member in archive:
                parts = PurePosixPath(member.name).parts
                if not member.isfile() or not parts or parts[0] != "coreruleset-4.25.2":
                    continue
                if parts[1:] == ("crs-setup.conf.example",):
                    kind = "CONFIG"
                elif len(parts) == 3 and parts[1] == "rules" and parts[2].endswith(".data"):
                    kind = "DATA"
                elif len(parts) == 3 and parts[1] == "rules" and parts[2].startswith("REQUEST-") and parts[2].endswith(".conf"):
                    kind = "RULES"
                else:
                    continue
                with archive.extractfile(member) as stream:
                    add(stream, "/".join(("crs", *parts[1:])), kind)
        names = {record["path"] for record in records}
        required = {"squid/icons/SN.png", "crs/crs-setup.conf.example",
                    "crs/rules/REQUEST-901-INITIALIZATION.conf", "crs/rules/REQUEST-949-BLOCKING-EVALUATION.conf"}
        required.update("squid/errors/ERR_" + code for code in ("ACCESS_DENIED", "INVALID_REQ", "CANNOT_FORWARD", "ICAP_FAILURE"))
        if not required <= names or len(names) > 1024 or sum(int(f["bytes"]) for f in records) > 256 << 20:
            raise ValueError("Bundle incomplete or exceeds runtime budget")
        manifest = dict(version=1, id=args.bundle_id, squid_version="7.8", modsecurity_version="3.0.18",
                        crs_version="4.25.2", normalization_version="web-v1", files=sorted(records, key=lambda f: f["path"]))
        metadata = stage / "manifest.json"
        metadata.write_bytes(json.dumps(manifest, separators=(",", ":")).encode())
        metadata.chmod(0o444)
        pin = dict(ID=args.bundle_id, ManifestSHA256=digest(metadata))
        for directory, _, _ in os.walk(stage):
            Path(directory).chmod(0o755)
        stage.rename(dest)
        return pin


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("squid-build", "worker", "library", "crs", "output"):
        parser.add_argument("--" + option, type=Path, required=True)
    parser.add_argument("--yajl", type=Path, help="Include libyajl.so.2 when absent on target hosts")
    parser.add_argument("--bundle-id", default="web-crs-4-25-2")
    print(json.dumps(assemble(parser.parse_args())))
