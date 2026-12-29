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
