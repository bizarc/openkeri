import gc
import json
import pathlib
import threading
from concurrent.futures import ThreadPoolExecutor

import openkeri
import pytest
from openkeri import OpenkeriError, Party, call, call_json

CASES = json.loads(
    (pathlib.Path(__file__).parents[2] / "cases.json").read_text(encoding="utf-8")
)


def by(what):
    return next(c for c in CASES if c["what"] == what)


SIGNED = json.loads(by("the signed message")["answer"])["message"]
PRE = json.loads(by("an inception")["answer"])["pre"]


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["what"])
def test_text_answers_as_the_library_does(case):
    assert call_json(case["operation"], case["arguments"]) == case["answer"]


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["what"])
def test_values_answer_as_the_library_does(case):
    arguments, answer = json.loads(case["arguments"]), json.loads(case["answer"])
    if answer.pop("ok"):
        got = call(case["operation"], arguments)
        # The order of the fields too.
        assert json.dumps(got) == json.dumps(answer)
    else:
        with pytest.raises(OpenkeriError) as refused:
            call(case["operation"], arguments)
        assert str(refused.value) == answer["error"]


def test_a_party_takes_a_log_and_shows_it():
    with Party() as party:
        party.call("take", stream=SIGNED)
        assert party.call("log", pre=PRE)["stream"].startswith(SIGNED[:80])
    with pytest.raises(OpenkeriError, match="no party"):
        party.call("log", pre=PRE)
    party.close()


def test_a_did_webs_is_resolved_from_its_two_files():
    did = json.loads(by("a did:webs written")["answer"])["did"]
    files = json.loads(by("the two files of a did:webs")["answer"])
    got = call("webs.resolve", did=did, did_json=files["did_json"], keri_cesr=files["keri_cesr"])
    assert got["resolved"] is True
    assert got["resolution"]["didDocument"] == files["document"]
    other = files["did_json"].replace("OKP", "EC")
    got = call("webs.resolve", did=did, did_json=other, keri_cesr=files["keri_cesr"])
    assert got["resolved"] is False
    assert got["resolution"]["didResolutionMetadata"]["error"]["type"].endswith("INVALID_DID_DOCUMENT")


def test_an_hpke_cipher_is_sealed_and_opened():
    keys = json.loads(by("the X25519 keys of a seed")["answer"])
    first = call("hpke.seal", public=keys["public"], plain="é 漢 🔑", info="i", aad="a")
    second = call("hpke.seal", public=keys["public"], plain="é 漢 🔑", info="i", aad="a")
    assert first["cipher"] != second["cipher"]
    opened = call("hpke.open", cipher=first["cipher"], private=keys["private"], info="i", aad="a")
    assert opened == {"plain": "é 漢 🔑"}
    with pytest.raises(OpenkeriError, match="does not open"):
        call("hpke.open", cipher=first["cipher"], private=keys["private"], info="i")


def test_a_party_is_used_from_any_thread():
    party = Party()
    with ThreadPoolExecutor(8) as pool:
        list(pool.map(lambda _: party.call("take", stream=SIGNED), range(32)))
        got = list(pool.map(lambda _: party.call("log", pre=PRE), range(32)))
    assert all(g == got[0] for g in got)


def test_a_number_names_no_party_on_another_thread():
    with Party() as party, pytest.raises(OpenkeriError, match="no party"):
        call("party.log", party=party.number, pre=PRE)


def test_watchers_on_one_thread_are_polled_together():
    seeds = [call("salt.new")["salt"] for _ in range(2)]
    seeds = [call("keep.key", salt=s, tier="test")["seed"] for s in seeds]
    first = Party(kind="watcher", seed=seeds[0])
    second = Party(kind="watcher", seed=seeds[1], beside=first)
    assert first.pre != second.pre
    asked = first.call("poll", parties=[first, second], pre=PRE, quorum=2)
    assert asked == {"agreement": "unknown"}


def test_a_party_that_is_dropped_ends_its_thread():
    def running():
        return [t for t in threading.enumerate() if t.name.startswith("openkeri-party")]

    gc.collect()
    before = set(running())
    party = Party()
    (thread,) = set(running()) - before
    del party
    gc.collect()
    thread.join(10)
    assert not thread.is_alive()


def test_what_json_cannot_hold_is_refused_here():
    with pytest.raises(ValueError):
        call_json("salt.new", "{}\0")
    with pytest.raises(ValueError):
        call("said", data={"d": "", "n": float("nan")})
    with pytest.raises(TypeError):
        call("said", data={"d": "", "n": object()})


def test_the_version_is_the_librarys():
    manifest = pathlib.Path(__file__).parents[3] / "openkeri-c" / "Cargo.toml"
    assert f'version = "{openkeri.library_version()}"' in manifest.read_text()
