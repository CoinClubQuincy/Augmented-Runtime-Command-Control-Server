"""Read-only physical filesystem inspection and conservative write admission.

Does not remove files, change filesystem reservations or execute maintenance.
Logical library quotas remain independent of physical capacity.
"""
from __future__ import annotations

import argparse
import json
import os
import stat
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from pathlib import Path

GIB = 1024 ** 3


@dataclass(frozen=True)
class Filesystem:
    path: str
    device: int
    total: int
    used: int
    free: int
    available: int
    inodes: int
    available_inodes: int

    @property
    def reserved(self) -> int:
        # Includes all free blocks unavailable to unprivileged callers.
        # Not a promise that these bytes can safely be released.
        return self.free - self.available

    @property
    def utilization(self) -> float:
        capacity = self.used + self.available
        return self.used / capacity if capacity else 1.0

    def report(self) -> dict:
        return {**asdict(self), "unavailable_free_bytes": self.reserved,
                "utilization": self.utilization,
                "warning": self.utilization >= .70,
                "bulk_restricted": self.utilization >= .80,
                "bulk_stopped": self.utilization >= .85,
                "critical": self.utilization >= .90}


def inspect(path: Path) -> Filesystem:
    """Inspect an existing directory; never silently fall back to its parent."""
    path = Path(path).resolve(strict=True)
    if not path.is_dir():
        raise ValueError("filesystem target must be a directory")
    v = os.statvfs(path)
    block = v.f_frsize or v.f_bsize
    if (block <= 0 or v.f_blocks <= 0 or
            not 0 <= v.f_bavail <= v.f_bfree <= v.f_blocks or
            not 0 <= v.f_favail <= v.f_files):
        raise ValueError("unusable filesystem counters")
    return Filesystem(str(path), path.stat().st_dev, v.f_blocks * block,
                      (v.f_blocks - v.f_bfree) * block, v.f_bfree * block,
                      v.f_bavail * block, v.f_files, v.f_favail)


def assess(fs: Filesystem, requested_bytes: int, *, minimum_free: int = GIB,
           stop_percent: int = 85, required_inodes: int = 16) -> dict:
    """Admission is conservative, not a reservation or concurrency guarantee."""
    for value in (requested_bytes, minimum_free, stop_percent, required_inodes):
        if type(value) is not int:
            raise ValueError("integer policy values required")
    if (requested_bytes < 0 or minimum_free < 0 or required_inodes < 1 or
            not 1 <= stop_percent <= 85):
        raise ValueError("invalid admission policy")
    reasons = []
    if not 0 <= fs.available <= fs.free <= fs.total or fs.used != fs.total - fs.free:
        reasons.append("invalid-counters")
    if fs.available - requested_bytes < minimum_free:
        reasons.append("insufficient-available-bytes")
    capacity = fs.used + fs.available
    if capacity <= 0 or (fs.used + requested_bytes) * 100 >= capacity * stop_percent:
        reasons.append("projected-utilization-limit")
    if fs.inodes <= 0 or not required_inodes <= fs.available_inodes <= fs.inodes:
        reasons.append("insufficient-or-unknown-inodes")
    return {"allowed": not reasons, "reasons": reasons,
            "requested_bytes": requested_bytes, "minimum_free_bytes": minimum_free,
            "stop_percent": stop_percent, "filesystem": fs.report()}


def require_capacity(path: Path, requested_bytes: int, *, expected_mount: Path | None = None) -> dict:
    """Fail closed if a configured mount is absent, even if its path exists."""
    try:
        target = Path(path).resolve(strict=True)
        if expected_mount is not None:
            mount = Path(expected_mount).resolve(strict=True)
            if not os.path.ismount(mount) or not target.is_relative_to(mount):
                raise ValueError("expected mount unavailable or target outside mount")
        result = assess(inspect(target), requested_bytes)
    except (OSError, ValueError, RuntimeError) as exc:
        raise PermissionError(f"storage admission unavailable: {exc}") from exc
    if not result["allowed"]:
        raise PermissionError("storage admission denied: " + ", ".join(result["reasons"]))
    return result



# Conservative allowance for acquisition receipts and SQLite WAL growth. This is
# a planning allowance, not an enforceable upper bound on database writes.
ACQUISITION_STATE_ALLOWANCE = 32 * 1024**2


def _existing_directory(path: Path) -> Path:
    """Resolve a planned directory using its nearest existing ancestor.

    Used only for explicitly planned acquisition paths, never for public status.
    A dangling symlink or a non-directory ancestor is an error.
    """
    current = Path(path).absolute()
    while not current.exists():
        if current.is_symlink() or current == current.parent:
            raise ValueError("unavailable acquisition directory")
        current = current.parent
    result = current.resolve(strict=True)
    if not result.is_dir():
        raise ValueError("acquisition ancestor is not a directory")
    return result


def _mount_for(vault: Path) -> Path | None:
    configured = os.environ.get("ARC_LIBRARY_EXPECTED_MOUNT")
    if configured:
        return Path(configured)
    if Path(os.path.abspath(vault)).is_relative_to(Path("/mnt/hdd")):
        return Path("/mnt/hdd")
    return None


def _validate_vault(vault: Path) -> Path:
    mount = _mount_for(vault)
    if mount is not None:
        expected = mount.resolve(strict=True)
        if (expected != Path(os.path.abspath(mount)) or not os.path.ismount(expected)
                or not vault.resolve().is_relative_to(expected)):
            raise ValueError("expected acquisition mount unavailable or vault outside mount")
    return _existing_directory(vault)


def acquisition_capacity(vault: Path, state_directory: Path, object_bytes: int) -> dict:
    """Check peak space for quarantine, CAS copy, and state on their actual devices.

    Multiple paths on the same device share the full projected requirement.
    Independent ARC workloads and non-ARC writers can still consume capacity.
    """
    if type(object_bytes) is not int or object_bytes < 0:
        raise ValueError("invalid acquisition size")
    vault = Path(vault)
    try:
        anchor = _validate_vault(vault)
        paths = [(vault / "quarantine", object_bytes),
                 (vault / "objects" / "sha256", object_bytes),
                 (Path(state_directory), ACQUISITION_STATE_ALLOWANCE)]
        snapshots = []
        required = {}
        for index, (path, amount) in enumerate(paths):
            directory = _existing_directory(path)
            if index < 2 and not directory.is_relative_to(anchor):
                raise ValueError("acquisition path escapes vault")
            mount = _mount_for(vault) if index < 2 else None
            if mount is not None and not directory.is_relative_to(mount.resolve(strict=True)):
                raise ValueError("acquisition path escapes expected mount")
            fs = inspect(directory)
            snapshots.append((str(path), fs))
            required[fs.device] = required.get(fs.device, 0) + amount
        reports = [{"target": path, **assess(fs, required[fs.device])}
                   for path, fs in snapshots]
        return {"allowed": all(x["allowed"] for x in reports), "targets": reports,
                "requested_object_bytes": object_bytes, "state_allowance_bytes": ACQUISITION_STATE_ALLOWANCE}
    except (OSError, ValueError, RuntimeError) as exc:
        return {"allowed": False, "error": str(exc), "targets": []}


def require_acquisition_capacity(vault: Path, state_directory: Path, object_bytes: int) -> dict:
    result = acquisition_capacity(vault, state_directory, object_bytes)
    if not result["allowed"]:
        reasons = result.get("error") or "; ".join(
            f"{x['target']}: {', '.join(x['reasons'])}" for x in result["targets"] if not x["allowed"])
        raise PermissionError("acquisition storage admission denied: " + reasons)
    return result


@contextmanager
def acquisition_lock(vault: Path, state_directory: Path):
    """Serialize cooperating acquisition workers sharing a vault on Linux.

    This is not a global disk reservation. Never remove the lock file while
    workers may run. OS releases the advisory lock on process exit.
    """
    try:
        import fcntl
    except ImportError as exc:
        raise PermissionError("acquisition storage lock unavailable") from exc
    vault = Path(vault)
    require_acquisition_capacity(vault, state_directory, 0)
    vault.mkdir(parents=True, exist_ok=True, mode=0o700)
    _validate_vault(vault)
    fd = os.open(vault / ".arc-storage-admission.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1 or info.st_mode & 0o077:
            raise PermissionError("unsafe acquisition lock file")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise PermissionError("another acquisition worker holds the storage lock") from exc
        require_acquisition_capacity(vault, state_directory, 0)
        yield
    finally:
        os.close(fd)


def census(root: Path, *, max_entries: int = 100_000, top: int = 30) -> dict:
    """Bounded same-device census. Allocated bytes, not reclaim estimates.

    Symlinks and detectable nested mounts are skipped. Hard-linked inodes are counted
    once across the entire scan. Attribution for shared inodes is first-seen.
    Same-device bind mounts may not be detectable via ismount. Partial or
    concurrently changing trees cannot certify recoverable capacity.
    """
    if not 1 <= max_entries <= 1_000_000 or not 1 <= top <= 100:
        raise ValueError("invalid census bounds")
    root = Path(root).resolve(strict=True)
    fs = inspect(root)
    seen = set()
    totals: dict[str, int] = {}
    largest: list[tuple[int, str]] = []
    pending = [(root, "")]
    errors = 0
    scanned = 0
    limited = False
    while pending and not limited:
        directory, group = pending.pop()
        try:
            directory_info = directory.stat(follow_symlinks=False)
            if not stat.S_ISDIR(directory_info.st_mode) or directory_info.st_dev != fs.device or (
                directory != root and os.path.ismount(directory)):
                continue
            with os.scandir(directory) as entries:
                for entry in entries:
                    if scanned >= max_entries:
                        limited = True
                        break
                    scanned += 1
                    try:
                        info = entry.stat(follow_symlinks=False)
                        if info.st_dev != fs.device or stat.S_ISLNK(info.st_mode):
                            continue
                        bucket = group or entry.name
                        if stat.S_ISDIR(info.st_mode) and os.path.ismount(entry.path):
                            continue
                        ident = (info.st_dev, info.st_ino)
                        if ident in seen:
                            continue
                        seen.add(ident)
                        allocated = info.st_blocks * 512
                        totals[bucket] = totals.get(bucket, 0) + allocated
                        if stat.S_ISDIR(info.st_mode):
                            pending.append((Path(entry.path), bucket))
                        elif stat.S_ISREG(info.st_mode):
                            largest.append((allocated, str(Path(entry.path).relative_to(root))))
                            largest.sort(reverse=True)
                            del largest[top:]
                    except OSError:
                        errors += 1
        except OSError:
            errors += 1
    return {"filesystem": fs.report(), "scanned_entries": scanned,
            "scan_complete_within_limits": not limited and errors == 0,
            "limit_reached": limited, "errors": errors,
            "allocated_bytes_observed": sum(totals.values()),
            "top_entries": [{"path": k, "allocated_bytes": v} for k, v in
                            sorted(totals.items(), key=lambda kv: (-kv[1], kv[0]))[:top]],
            "largest_files": [{"path": p, "allocated_bytes": n} for n, p in largest],
            "reclaimable_bytes": None,
            "note": "Read-only best-effort scan; no cleanup or reclaimability certification."}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("status", "census", "admit"):
        cmd = sub.add_parser(name)
        cmd.add_argument("path", type=Path)
        if name == "census":
            cmd.add_argument("--max-entries", type=int, default=100_000)
        elif name == "admit":
            cmd.add_argument("--bytes", type=int, required=True)
            cmd.add_argument("--expected-mount", type=Path)
    args = parser.parse_args()
    try:
        if args.command == "status":
            result = inspect(args.path).report()
        elif args.command == "census":
            result = census(args.path, max_entries=args.max_entries)
        else:
            result = require_capacity(args.path, args.bytes, expected_mount=args.expected_mount)
        print(json.dumps(result, indent=2))
        return 0
    except (OSError, ValueError, RuntimeError) as exc:
        print(json.dumps({"allowed": False, "error": str(exc)}))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
