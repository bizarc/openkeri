#!/usr/bin/env python3
"""Packs a directory as a .tar.gz that is the same bytes on every machine.

The entries are in name order. Each has the time SOURCE_DATE_EPOCH, owner and
group 0 with no names, and mode 0644, or 0755 for a directory. The gzip header
holds no file name and no time. Python writes both layers, so the result does
not depend on which tar or gzip a machine has.

Usage:
  SOURCE_DATE_EPOCH=<seconds> python3 tools/repeatable/pack.py <dir> <output.tar.gz>
"""

import gzip
import io
import os
import pathlib
import sys
import tarfile


def main() -> None:
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    root, target = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
    epoch = os.environ.get("SOURCE_DATE_EPOCH", "")
    if not epoch.isdigit():
        sys.exit("SOURCE_DATE_EPOCH must be set to a whole number of seconds")
    names = sorted(p.relative_to(root).as_posix() for p in root.rglob("*"))
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name in names:
            path = root / name
            if path.is_symlink() or not (path.is_dir() or path.is_file()):
                sys.exit(f"{path}: only files and directories are packed")
            info = tarfile.TarInfo(name)
            info.mtime = int(epoch)
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            if path.is_dir():
                info.type, info.mode = tarfile.DIRTYPE, 0o755
                tar.addfile(info)
            else:
                data = path.read_bytes()
                info.mode, info.size = 0o644, len(data)
                tar.addfile(info, io.BytesIO(data))
    with open(target, "wb") as out:
        with gzip.GzipFile(filename="", mode="wb", fileobj=out, compresslevel=9, mtime=0) as gz:
            gz.write(buffer.getvalue())
    print(f"{target}: {target.stat().st_size} bytes, {len(names)} entries")


if __name__ == "__main__":
    main()
