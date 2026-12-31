"""awindex contract: offline resolve, search, trust and check over a temp checkout."""
import json

from awindex import cli, netindex


def _write(root, rec):
    (root / f"{rec['id']}.json").write_text(json.dumps(rec), encoding="utf-8")


REC = {"id": "a.example", "kind": "site", "title": "A", "url": "https://a.example",
       "tags": ["alpha"], "names": ["a.aither"],
       "route": {"type": "web", "target": "https://a.example"},
       "provenance": {"added_by": "t", "sources": ["x"],
                      "validated": {"at": "2026-01-01", "by": "t", "method": "http-200"}}}


def test_self_test_passes():
    assert cli.main(["--self-test"]) == 0


def test_resolve_and_search_offline(tmp_path, capsys):
    _write(tmp_path, REC)
    assert cli.main(["--root", str(tmp_path), "resolve", "a"]) == 0
    assert '"target": "https://a.example"' in capsys.readouterr().out
    assert cli.main(["--root", str(tmp_path), "resolve", "zz"]) == 1
    assert cli.main(["--root", str(tmp_path), "search", "alpha"]) == 0


def test_check_flags_a_name_collision(tmp_path):
    _write(tmp_path, REC)
    _write(tmp_path, {**REC, "id": "b.example"})
    assert cli.main(["--root", str(tmp_path), "check"]) == 1


def test_check_on_nothing_cannot_judge(tmp_path):
    assert cli.main(["--root", str(tmp_path), "check"]) == 2


def test_trust_is_computed_not_typed():
    r = netindex._parse(None, {**REC, "trust": "vouched"})
    assert netindex.TIERS[netindex.trust(r)] == "reachable"


def test_mcp_tools_offline(tmp_path):
    from awindex.mcp_server import Tools

    _write(tmp_path, REC)
    t = Tools(root=tmp_path)
    assert t.resolve("a")["target"] == "https://a.example"
    assert t.resolve("zz") == {"name": "zz.aither", "found": False}
    hits = t.search("alpha", limit=500)
    assert [h["id"] for h in hits] == ["a.example"] and hits[0]["trust"] == "reachable"
    assert t.show("a.example")["title"] == "A"
    assert t.show("nope")["found"] is False
    assert t.search("x" * 10000) == []          # capped, not an error


def test_osint_evidence_only_lowers_trust():
    vouched = {**REC, "provenance": {**REC["provenance"],
               "vouches": [{"by": "u", "at": "x"}, {"by": "w", "at": "x"}]}}

    def tier(ev):
        rec = {**vouched, "provenance": {**vouched["provenance"], "evidence": ev}}
        return netindex.TIERS[netindex.trust(netindex._parse(None, rec))]

    assert tier({}) == "vouched"
    assert tier({"sanctions_hits": 1}) == "submitted"
    assert tier({"threat_level": "CRITICAL"}) == "submitted"
    assert tier({"domain_age_days": 3}) == "reachable"
    assert tier({"shared_host": "github.io", "threat_level": "HIGH"}) == "vouched"


def test_name_normalization_blocks_traversal_and_junk(tmp_path, monkeypatch):
    from awindex.mcp_server import Tools

    called = []
    monkeypatch.setattr(cli, "_fetch", lambda p: called.append(p) or None)
    assert netindex.normalize_name("Neocities.") == "neocities.aither"
    assert netindex.normalize_name("sub.site.aither") == "sub.site.aither"
    for bad in ("", "   ", ".aither", "../secret", "a/b", "a?x=1", "a#frag", "a b", "..aither"):
        assert netindex.normalize_name(bad) is None, bad
        assert cli.main(["--web", "resolve", bad]) == 1
    t = Tools(web=True)
    res = t.resolve("../../index")
    assert res["found"] is False and "invalid" in res.get("error", "")
    assert called == [], "invalid names must never hit the network"


def test_malformed_record_types_become_findings_not_crashes(tmp_path):
    bad = {
        "id": "bad.example",
        "kind": "site",
        "title": "Bad",
        "names": ["../evil.aither", ".aither"],
        "route": "not-a-dict",
        "edges": ["not-a-dict"],
        "provenance": {"added_by": "t", "sources": ["x"], "validated": "not-a-dict",
                       "vouches": "not-a-list", "evidence": {"sanctions_hits": None,
                                                             "domain_age_days": True}},
        "listing": {"hours": ["Mo-Fr 09:00-24:59"]},
        "download": {"slug": "../escape", "short": "https://a30.link/../escape",
                     "target": "https://example.com/a.bin"},
    }
    _write(tmp_path, bad)
    recs, load_findings = netindex.load(tmp_path)
    assert len(recs) == 1 and load_findings == []
    findings = netindex.validate(recs)
    codes = {f.code for f in findings}
    assert {"NI004", "NI005", "NI006", "NI008", "NI009", "NI010", "NI011"} <= codes
    # trust() must not raise on None sanctions_hits or bool domain_age_days
    assert netindex.trust(recs[0]) == 0


def test_validated_date_requires_strict_yyyy_mm_dd():
    bad_date = {**REC, "provenance": {**REC["provenance"],
                "validated": {"at": "20260101", "by": "t", "method": "http-200"}}}
    findings = netindex.validate([netindex._parse(None, bad_date)])
    assert any(f.code == "NI008" and "YYYY-MM-DD" in f.message for f in findings)


def test_explicit_root_never_falls_back_to_web(tmp_path, monkeypatch):
    called = []
    monkeypatch.setattr(cli, "_fetch", lambda p: called.append(p) or None)
    empty = tmp_path / "empty_records"
    empty.mkdir()
    assert cli.main(["--root", str(empty), "resolve", "a"]) == 2
    assert cli.main(["--root", str(tmp_path / "nonexistent"), "search", "alpha"]) == 2
    assert called == []


def test_search_prefers_higher_trust_and_matches_listing(tmp_path):
    low = {**REC, "id": "a-low.example", "title": "Garden Hub", "names": ["low.aither"],
           "provenance": {"added_by": "t", "sources": ["x"],
                          "validated": {"at": "2026-01-01", "by": "t", "method": "submitted"}}}
    high = {**REC, "id": "z-high.example", "title": "Garden Hub", "names": ["high.aither"],
            "listing": {"category": "community", "description": "curated pixel archive"},
            "provenance": {**REC["provenance"],
                           "vouches": [{"by": "u", "at": "2026-01-02"},
                                       {"by": "w", "at": "2026-01-03"}]}}
    _write(tmp_path, low)
    _write(tmp_path, high)
    idx = netindex.Index.from_root(tmp_path)
    hits = idx.search("garden")
    assert [r.id for r in hits] == ["z-high.example", "a-low.example"]
    assert [r.id for r in idx.search("pixel")] == ["z-high.example"]

    from awindex.mcp_server import Tools
    t = Tools(root=tmp_path)
    mcp_hits = t.search("garden")
    assert [h["id"] for h in mcp_hits] == ["z-high.example", "a-low.example"]
    shown = t.show("z-high.example")
    assert shown["listing"]["category"] == "community"
    assert len(shown["provenance"]["vouches"]) == 2


def test_neighbours_cli_and_mcp_and_route_cannot_shadow_id(tmp_path, capsys):
    a = {**REC, "id": "a.example", "names": ["a.aither"],
         "route": {"type": "web", "target": "https://a.example", "id": "spoofed"},
         "edges": [{"rel": "links_to", "to": "b.example"}]}
    b = {**REC, "id": "b.example", "names": ["b.aither"], "edges": []}
    _write(tmp_path, a)
    _write(tmp_path, b)

    idx = netindex.Index.from_root(tmp_path)
    assert idx.resolve("A.AITHER.")["id"] == "a.example"
    assert idx.resolve("A.AITHER.")["name"] == "a.aither"

    assert cli.main(["--root", str(tmp_path), "neighbours", "b.example"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out == {"id": "b.example",
                   "neighbours": [{"direction": "in", "rel": "links_to", "id": "a.example"}]}

    from awindex.mcp_server import Tools
    t = Tools(root=tmp_path)
    res = t.neighbours("a.example")
    assert res["found"] is True
    assert res["neighbours"] == [{"direction": "out", "rel": "links_to", "id": "b.example"}]
    assert t.neighbours("missing")["found"] is False
