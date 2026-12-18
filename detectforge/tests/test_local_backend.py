"""Semantics of the DuckDB backend: every Sigma modifier it claims to support."""
from __future__ import annotations

from conftest import ev, make_rule

from detectforge.localbackend import LocalEngine


def hits(rule, events):
    return LocalEngine(events).match(rule)


def test_contains_startswith_endswith_case_insensitive():
    r = make_rule({"sel": {"CommandLine|contains": "EvIl", "Image|startswith": "/tmp/", "User|endswith": "ROOT"}})
    assert hits(r, [ev(CommandLine="run evil now", Image="/TMP/x", User="toor")]) == []
    assert hits(r, [ev(CommandLine="run evil now", Image="/TMP/x", User="Root")]) == [0]


def test_contains_all_and_list_or():
    r = make_rule({"sel": {"CommandLine|contains|all": ["a", "b"]}, "any": {"Image": ["/x", "/y"]}}, "sel or any")
    assert hits(r, [ev(CommandLine="ab"), ev(CommandLine="a"), ev(Image="/Y"), ev(Image="/z")]) == [0, 2]


def test_wildcards_are_escaped_not_interpreted():
    r = make_rule({"sel": {"CommandLine|contains": "100%_done"}})
    assert hits(r, [ev(CommandLine="x 100%_done"), ev(CommandLine="x 100abdone")]) == [0]


def test_regex_with_and_without_flags():
    r = make_rule({"sel": {"CommandLine|re": "^ab+c$"}, "ci": {"Image|re|i": "^/BIN"}}, "sel or ci")
    assert hits(r, [ev(CommandLine="abbc"), ev(CommandLine="ABBC"), ev(Image="/bin/sh")]) == [0, 2]


def test_cidr_ipv4():
    r = make_rule({"sel": {"DestinationIp|cidr": ["10.0.0.0/8", "192.168.1.0/24"]}})
    got = hits(r, [ev(DestinationIp="10.9.9.9"), ev(DestinationIp="192.168.1.77"), ev(DestinationIp="192.168.2.1"),
                   ev(DestinationIp="8.8.8.8"), ev(DestinationIp="not-an-ip"), ev()])
    assert got == [0, 1]


def test_numbers_and_comparisons():
    r = make_rule({"sel": {"EventID": 4688}, "big": {"Port|gt": 1024}}, "sel or big")
    assert hits(r, [ev(EventID=4688), ev(EventID="4688"), ev(Port=2000), ev(Port=80)]) == [0, 1, 2]


def test_exists_and_null():
    r = make_rule({"sel": {"A|exists": True}, "nul": {"B": None}}, "sel and nul")
    assert hits(r, [ev(A="1"), ev(A="1", B="x"), ev(B="y")]) == [0]


def test_not_over_missing_field_does_not_drop_event():
    """A filter on an absent field must silently stop filtering (SIEM behaviour), not hide the alert."""
    r = make_rule({"sel": {"Image": "/bin/sh"}, "flt": {"ParentImage": "/ok"}}, "sel and not flt")
    assert hits(r, [ev(Image="/bin/sh"), ev(Image="/bin/sh", ParentImage="/ok"), ev(Image="/bin/sh", ParentImage="/no")]) == [0, 2]


def test_one_of_and_keywords_and_fieldref():
    r = make_rule({"s_a": {"Image": "/a"}, "s_b": {"Image": "/b"}}, "1 of s_*")
    assert hits(r, [ev(Image="/a"), ev(Image="/b"), ev(Image="/c")]) == [0, 1]
    k = make_rule({"kw": ["secret-token"]}, "kw")
    assert hits(k, [ev(msg="has SECRET-token inside"), ev(msg="nothing")]) == [0]
    f = make_rule({"sel": {"Image|fieldref": "ParentImage"}})
    assert hits(f, [ev(Image="/A", ParentImage="/a"), ev(Image="/A", ParentImage="/b")]) == [0]


def test_logsource_routing():
    r = make_rule({"sel": {"Image": "/x"}}, product="linux", category="process_creation")
    events = [
        {"_product": "linux", "_category": "process_creation", "Image": "/x"},
        {"_product": "windows", "_category": "process_creation", "Image": "/x"},
        {"_product": "linux", "_category": "file_event", "Image": "/x"},
    ]
    assert hits(r, events) == [0]
    svc = make_rule({"sel": {"EventID": 1102}}, product="windows", category=None, service="security")
    assert hits(svc, [{"_product": "windows", "_service": "security", "EventID": 1102},
                      {"_product": "windows", "_service": "system", "EventID": 1102}]) == [0]
