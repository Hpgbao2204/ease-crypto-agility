"""Fast checks of the rules that the measurements rest on: `python -m pytest tests`."""
import json

import numpy as np
import pandas as pd
import pytest
from scipy import stats as st

from cascan import agility, blocks, catalog, config, inventory, mining, oracle, stats, szz, tscg
from cascan.compiled import java, rust


@pytest.mark.parametrize("leaf,family,lang,expected", [
    ("Sign", "sig", "go", "sign"), ("VerifySignature", "sig", "go", "verify"), ("Ecrecover", "sig", "go", "verify"),
    ("sha256", "hash", "rust", "hash"), ("encrypt", "sym", "rust", "encrypt"), ("Pbkdf2", "kdf", "go", "kdf"),
    ("from_bytes", "sig", "rust", None), ("getPublicKey", "sig", "java", None), ("Write", "hash", "go", None),
])
def test_operation(leaf, family, lang, expected):
    assert catalog.operation(leaf, family, lang) == expected


@pytest.mark.parametrize("bits,expected", [
    ((0, 1, 1, 1, 0), 4), ((0, 1, 1, 0, 1), 3), ((0, 1, 0, 1, 1), 2), ((1, 1, 1, 1, 1), 1), ((1, 1, 1, 1, 0), 0), ((0, 0, 1, 1, 0), 0)])
def test_level(bits, expected):
    assert agility.level(*map(bool, bits)) == expected


def test_score_bounds_and_effect_of_hardwired_sites():
    assert agility.score(pd.Series([4, 4])) == 1.0
    assert agility.score(pd.Series([0, 0])) == 0.0
    assert agility.score(pd.Series([4] * 9 + [0])) > agility.score(pd.Series([4] * 5 + [0] * 5)) > 0


def test_entropy():
    assert agility.entropy(pd.Series(["a"] * 5), 10) == 0
    assert agility.entropy(pd.Series(list("abcd")), 4) == pytest.approx(1)


def test_scheme_selection():
    assert agility.selects_scheme("switch k := key.(type) { case *secp256k1.PubKey: a() ; case ed25519.PubKey: b() }")
    assert agility.selects_scheme("match sig { Signature::Ed25519(s) => a(), Signature::Secp256k1(s) => b() }")
    assert not agility.selects_scheme("match result { Ok(x) => x, Err(e) => return }")


@pytest.mark.parametrize("line,names", [
    ('blst = "0.3"', ["blst"]), ('k256 = { version = "0.13", features = ["ecdsa"] }', ["k256"]),
    ('bls = { path = "../crypto/bls" }', []), ("github.com/supranational/blst v0.3.11", ["supranational", "blst"]),
    ("github.com/x/blst v0.3.11 // indirect", []), ("implementation 'org.bouncycastle:bcprov-jdk18on:1.78'", ["bcprov-jdk18on"]),
    ('<PackageReference Include="Nethermind.Crypto.Bls" />', ["Nethermind.Crypto.Bls"])])
def test_dependency_names(line, names):
    assert mining.dep_names(line) == names


def test_statistics():
    assert stats.holm([0.01, 0.04, 0.03]) == pytest.approx([0.03, 0.06, 0.06])
    assert stats.cliffs_delta([3, 4], [1, 2]) == 1
    assert stats.kendalls_w(np.array([[1, 1], [2, 2], [3, 3]])) == pytest.approx(1)
    rng = np.random.default_rng(0)
    z = rng.normal(size=300)
    x, y = z + rng.normal(size=300) * .3, z + rng.normal(size=300) * .3
    assert st.spearmanr(x, y)[0] > .8 and abs(stats.partial_spearman(x, y, z)) < .15


def test_block_parsers():
    assert blocks._proto_count(bytes([0x0A, 1, 0, 0x12, 1, 0, 0x1A, 2, 9, 9, 0x1A, 1, 9]), 3) == 2
    tx = {"vin": [{"witness": ["30" + "00" * 70, "02" + "00" * 32]}, {"witness": ["ab" * 64]}]}
    assert blocks._btc_signatures(tx) == 2


def test_inventory_end_to_end(tmp_path, monkeypatch):
    """A small Rust client: one direct hash, one signature through a client module, one accessor."""
    src = tmp_path / "repo" / "app" / "src"
    (src / "crypto").mkdir(parents=True)
    (tmp_path / "repo" / "app" / "Cargo.toml").write_text('[package]\nname = "app"\n')
    (src / "crypto" / "mod.rs").write_text(
        "use k256::ecdsa::SigningKey;\npub fn sign_payload(k: &SigningKey, m: &[u8]) -> Vec<u8> { k.sign_prehash(m) }\n")
    (src / "main.rs").write_text(
        "use sha2::{Digest, Sha256};\nuse crate::crypto::sign_payload;\n"
        "fn run(m: &[u8]) {\n    let d = Sha256::digest(m);\n    let s = sign_payload(&key(), &d);\n    let t = d.len();\n}\n")
    for mod in (inventory, agility):
        monkeypatch.setattr(mod, "OUT", tmp_path / "out")
    files = sorted((tmp_path / "repo").rglob("*.rs"))
    e, f = tmp_path / "e.jsonl", tmp_path / "f.jsonl"
    tscg.build(tmp_path / "repo", "rust", files, e, f)
    df, _ = inventory.build("reth", "rust", e, f, "src:")
    got = {(r.line, r.family, r.op, bool(r.omega)) for r in df.itertuples()}
    assert (4, "hash", "hash", False) in got
    assert not any(line == 6 for line, *_ in got)


def test_static_initialisers_and_enum_patterns(tmp_path):
    (tmp_path / "Z.java").write_text("import a.Hash;\nclass Z {\n  static byte[] h;\n  static {\n    h = Hash.sha256(h);\n  }\n}\n")
    e, f = tmp_path / "e.jsonl", tmp_path / "f.jsonl"
    tscg.build(tmp_path, "java", [tmp_path / "Z.java"], e, f)
    assert any(x["line"] == 5 and "<static>" in x["caller"] for x in map(json.loads, e.read_text().splitlines()))
    (tmp_path / "z.rs").write_text(
        "use k::{SigA, SigB};\nenum S { A { s: SigA }, B(SigB) }\nimpl S {\n fn check(&self) { match self {\n"
        "  Self::A { s } => s.verify(1),\n  Self::B(x) => x.verify(1),\n } } }\n")
    tscg.build(tmp_path, "rust", [tmp_path / "z.rs"], e, f)
    got = {(x["line"], x["callee"]) for x in map(json.loads, e.read_text().splitlines())}
    assert any(n == 5 and "SigA" in v for n, v in got) and any(n == 6 and "SigB" in v for n, v in got), got


def test_base_revision_skips_imported_library_history(tmp_path):
    """A squashed library import has its own root, so its parent is not the client before the event."""
    import subprocess
    from cascan import pre
    run = lambda *a: subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *a], cwd=tmp_path, check=True,
                                    capture_output=True, text=True).stdout.strip()
    run("init", "-q", "-b", "main")
    for i in range(4):
        (tmp_path / f"client{i}.txt").write_text("x")
    run("add", "."), run("commit", "-qm", "client")
    before = run("rev-parse", "HEAD")
    run("checkout", "-q", "--orphan", "lib"), run("rm", "-rfq", ".")
    (tmp_path / "lib.txt").write_text("y")
    run("add", "."), run("commit", "-qm", "lib 1"), run("commit", "-qm", "Squashed 'lib/' changes", "--allow-empty")
    squash = run("rev-parse", "HEAD")
    run("checkout", "-q", "main"), run("merge", "-q", "--allow-unrelated-histories", "-m", "merge", squash)
    run("tag", "v1")
    assert pre.base_revision(tmp_path, "v1", squash) == before


def test_config_is_consistent():
    cfg = config.load()
    wire = agility.wire_table()
    assert {c.id for c in cfg.clients} == set(wire)
    assert all(set(t) == {"tx", "cons", "p2p", "key", "vm"} for t in wire.values())


def _sites(*rows):
    return pd.DataFrame(rows, columns=["file", "line", "fn", "family", "alg", "api"])


def test_match_with_compiler_is_one_to_one():
    ref = _sites(("a.rs", 10, "m::f", "sig", "ed25519", "ext:x::verify"), ("a.rs", 90, "m::g", "sig", "ed25519", "ext:x::verify"))
    tool = _sites(("a.rs", 11, "m::f", "sig", "ed25519", "ext:x::verify"), ("a.rs", 12, "m::f", "sig", "ed25519", "ext:x::verify"),
                  ("a.rs", 70, "m::g", "sig", "ed25519", "ext:y::verify"), ("a.rs", 11, "m::f", "hash", "sha2-256", "ext:x::digest"))
    v = [r["verdict"] for r in oracle.match(tool, ref)]
    assert v == ["both", "tool only", "both", "tool only"]         # the third matches by function and callee, not by line


def test_ratio_interval():
    r = oracle.ratio(90, 100)
    assert r["lo"] < r["p"] == 0.9 < r["hi"] <= 1
    assert oracle.ratio(0, 0)["p"] is None


def test_varint_and_descriptor():
    assert rust._varint(bytes([0xAC, 0x02]), 0) == (300, 2)
    assert java.n_args("(I[BLjava/lang/String;[[J)V") == 4


@pytest.mark.parametrize("text,group,value", [
    ("fix panic introduced in 1a2b3c4d", "sha", "1a2b3c4d"), ("Fix regression from #1234", "pr", "1234"),
    ("fix bug introduced by https://github.com/o/r/pull/77", "pr", "77")])
def test_stated_cause(text, group, value):
    assert szz.STATED.search(text).group(group) == value


def test_mention_is_no_stated_cause():
    assert not szz.STATED.search("fix panic, see #1234")


def test_nearest_anchor_keeps_ties():
    succ = {"a": {"b", "x"}, "b": {"c"}, "x": {"c"}}
    d = {"tx": inventory.distances(succ, {"b"}), "vm": inventory.distances(succ, {"x"}), "p2p": inventory.distances(succ, {"a"})}
    assert inventory.nearest(d, "c") == "tx,vm"
    assert inventory.nearest(d, "zzz") == ""


def test_confirmation_needs_a_call_of_the_family():
    class M:
        c = type("C", (), {"lang": "go"})
        text = ["+x"]
        numstat = lambda self, sha: {"churn": {"a.go": 5}}
        patch = lambda self, sha: {"a.go": "\n".join(["@@", *self.text])}
    e, m = {"family": "sig", "commits": "1"}, M()
    m.text = ["+// verify with secp256r1", "+const gas = secp256r1Gas"]
    assert mining.Miner.api_lines(m, e) == 0
    m.text = ["+\tok := secp256r1.Verify(hash, r, s)"]
    assert mining.Miner.api_lines(m, e) == 1

