"""Builds the shared library of openkeri-c and puts it in the wheel.

The wheel holds no Python extension, so one wheel serves each version of
Python 3 on one platform. OPENKERI_LIBRARY names a library that is built
already; without it, cargo builds one.
"""

import os
import pathlib
import shutil
import subprocess
import sys

from setuptools import Distribution, setup
from setuptools.command.bdist_wheel import bdist_wheel
from setuptools.command.build_py import build_py

ROOT = pathlib.Path(__file__).resolve().parents[2]
NAME = {"darwin": "libopenkeri_c.dylib", "win32": "openkeri_c.dll"}.get(
    sys.platform, "libopenkeri_c.so"
)
# The oldest macOS the library is built for.
MACOS = "11.0"


def library() -> pathlib.Path:
    if given := os.environ.get("OPENKERI_LIBRARY"):
        return pathlib.Path(given)
    subprocess.run(
        ["cargo", "build", "--locked", "--release", "-p", "openkeri-c"],
        cwd=ROOT,
        env={"MACOSX_DEPLOYMENT_TARGET": MACOS, **os.environ},
        check=True,
    )
    return ROOT / os.environ.get("CARGO_TARGET_DIR", "target") / "release" / NAME


class Build(build_py):
    def run(self):
        super().run()
        to = pathlib.Path(self.build_lib) / "openkeri"
        if self.editable_mode:
            to = pathlib.Path(__file__).parent / "src" / "openkeri"
        to.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(library(), to / NAME)


class Wheel(bdist_wheel):
    def get_tag(self):
        platform = super().get_tag()[2]
        if sys.platform == "darwin":
            # Python's own tag says what Python was built for, which can be both processors. The
            # wheel is for those its library is built for.
            built = pathlib.Path(self.bdist_dir) / "openkeri" / NAME
            archs = subprocess.run(
                ["lipo", "-archs", built], check=True, capture_output=True, text=True
            ).stdout.split()
            arch = archs[0] if len(archs) == 1 else "universal2"
            platform = f"macosx_{MACOS.replace('.', '_')}_{arch}"
        return "py3", "none", platform


class Native(Distribution):
    """Has a library for one platform, though no Python extension."""

    def has_ext_modules(self):
        return True


setup(cmdclass={"build_py": Build, "bdist_wheel": Wheel}, distclass=Native)
