"""KERI, ACDC and CESR: the JSON interface of the openkeri library.

``call`` runs one operation. ``Party`` is a controller, a witness, a watcher or
a registrar that keeps state. The operations and their arguments are listed at
https://docs.rs/openkeri/latest/openkeri/api/.
"""

from __future__ import annotations

import ctypes
import json
import pathlib
import sys
from collections.abc import Mapping
from concurrent.futures import ThreadPoolExecutor
from typing import Any

__all__ = ["OpenkeriError", "Party", "Table", "call", "call_json", "library_version"]


class OpenkeriError(Exception):
    """An operation was refused. The text says why."""


_name = {"darwin": "libopenkeri_c.dylib", "win32": "openkeri_c.dll"}.get(
    sys.platform, "libopenkeri_c.so"
)
_library = ctypes.CDLL(str(pathlib.Path(__file__).with_name(_name)))
_library.openkeri_call.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
# A plain pointer: with c_char_p, ctypes would copy the text and lose the pointer to free.
_library.openkeri_call.restype = ctypes.c_void_p
_library.openkeri_free.argtypes = [ctypes.c_void_p]
_library.openkeri_free.restype = None
_library.openkeri_version.argtypes = []
_library.openkeri_version.restype = ctypes.c_char_p


def library_version() -> str:
    """The version of the native library in this package."""
    return _library.openkeri_version().decode()


def call_json(operation: str, arguments: str) -> str:
    """Runs one operation on JSON text and gives its answer as it came, refusals too."""
    if "\0" in operation or "\0" in arguments:
        raise ValueError("a NUL ends text in C: JSON writes one as \\u0000")
    answer = _library.openkeri_call(operation.encode(), arguments.encode())
    try:
        return ctypes.string_at(answer).decode()
    finally:
        _library.openkeri_free(answer)


def _number(value: Any) -> Any:
    if isinstance(value, Party):
        return value.number
    raise TypeError(f"{type(value).__name__} is not a value that JSON has")


def call(operation: str, arguments: Mapping[str, Any] | None = None, /, **more: Any) -> dict[str, Any]:
    """Runs one operation and gives what it answers.

    Arguments go in by name. One whose name Python keeps for itself, such as
    ``with``, goes in a mapping: ``call(operation, {"with": 0})``. The order of
    the fields in a mapping is kept, since a digest is taken over it.

    Raises OpenkeriError where the operation is refused.
    """
    given = json.dumps({**(arguments or {}), **more}, allow_nan=False, default=_number)
    answer: dict[str, Any] = json.loads(call_json(operation, given))
    if not answer.pop("ok"):
        raise OpenkeriError(answer["error"])
    return answer


class Party:
    """A party that keeps state, from ``party.open`` to ``party.close``.

    The library ties a party to the thread that opened it, so a Party has a
    thread of its own and can be used from any thread. Its calls run one at a
    time. ``beside`` puts it on another party's thread, which ``party.poll``
    asks of the watchers it compares::

        with Party(kind="controller") as party:
            party.call("take", stream=stream)
            party.call("state", pre=pre)
    """

    def __init__(self, arguments: Mapping[str, Any] | None = None, /, *, beside: Party | None = None, **more: Any):
        self._thread = beside._thread if beside else ThreadPoolExecutor(1, "openkeri-party")
        opened = self._thread.submit(call, "party.open", arguments, **more).result()
        self.number: int = opened["party"]
        """The number the library knows this party by."""
        self.pre: str | None = opened.get("pre")
        """The party's identifier, where it has one."""

    def call(self, operation: str, arguments: Mapping[str, Any] | None = None, /, **more: Any) -> dict[str, Any]:
        """Runs ``party.<operation>`` on this party."""
        given = {**(arguments or {}), **more, "party": self.number}
        return self._thread.submit(call, f"party.{operation}", given).result()

    def close(self) -> None:
        """Forgets the party and what it holds. A party that is closed already stays so."""
        self.call("close")

    def __enter__(self) -> Party:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


class Table:
    """A table of relationships of the Trust Spanning Protocol, from
    ``tsp.table.open`` to ``tsp.table.close``.

    The library ties a table to the thread that opened it, as it does a party,
    so a Table has a thread of its own and can be used from any thread. Its
    calls run one at a time. ``records`` is what ``export`` gave of an earlier
    table, which this one goes on from::

        with Table() as table:
            message = table.call("invite", sender=ours, receiver=theirs)["message"]
            kept = table.call("export")["records"]
    """

    def __init__(self, records: Mapping[str, Any] | None = None):
        self._thread = ThreadPoolExecutor(1, "openkeri-table")
        given = {} if records is None else {"records": records}
        self.number: int = self._thread.submit(call, "tsp.table.open", given).result()["table"]
        """The number the library knows this table by."""

    def call(self, operation: str, arguments: Mapping[str, Any] | None = None, /, **more: Any) -> dict[str, Any]:
        """Runs ``tsp.table.<operation>`` on this table."""
        given = {**(arguments or {}), **more, "table": self.number}
        return self._thread.submit(call, f"tsp.table.{operation}", given).result()

    def close(self) -> None:
        """Forgets the table and what it holds. A table that is closed already stays so."""
        self.call("close")

    def __enter__(self) -> Table:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()
