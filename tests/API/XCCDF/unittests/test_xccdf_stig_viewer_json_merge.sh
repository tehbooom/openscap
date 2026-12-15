#!/usr/bin/env bash
. $builddir/tests/test_common.sh

set -e
set -o pipefail

command -v python3 > /dev/null || exit 255

# Full validation of exported results fails on hosts that report no target
# name (e.g. no /etc/hostname); that is unrelated to this test.
unset OSCAP_FULL_VALIDATION

# Rules sharing one STIG id are checked by tiny SCE scripts with differing
# results (no OVAL needed). The merged result per STIG id must follow the
# priority in xccdf_result_foreach_stig_rule_result():
#   PASS loses to anything else; ERROR > FAIL > UNKNOWN; otherwise the
#   lower xccdf_test_result_type_t value wins.

name=$(basename $0 .sh)
xccdf=$srcdir/${name}.xccdf.xml
tmpdir=$(mktemp -d -t ${name}.XXXXXX)
trap 'rm -rf "$tmpdir"' EXIT
profile=xccdf_org.example_profile_stigmerge

$OSCAP xccdf eval --profile $profile --stig-viewer $tmpdir/stig.xml \
	--stig-viewer-json $tmpdir/stig.json --results-json $tmpdir/results.json \
	$xccdf > /dev/null || [ $? -eq 2 ]

python3 - $tmpdir/stig.xml $tmpdir/stig.json $tmpdir/results.json <<'PYEOF'
import json, sys
import xml.etree.ElementTree as ET

def ndjson(path):
    raw = open(path, encoding="utf-8").read()
    assert raw.endswith("\n")
    lines = raw.split("\n")[:-1]
    recs = [json.loads(l) for l in lines]
    assert recs[0]["type"] == "result"
    assert all(r["type"] == "rule_result" and r["result_id"] == recs[0]["id"] for r in recs[1:])
    return recs[0], recs[1:]

# The SCE scripts must really produce the individual results
d, raw = ndjson(sys.argv[3])
assert not d.get("stig_viewer_ids", False)
indiv = {r["idref"]: r["result"] for r in raw}
want = {"pass": "pass", "fail": "fail", "error": "error", "unknown": "unknown",
        "na": "notapplicable", "info": "informational"}
scripts = {
    "M01": ["pass", "fail"], "M02": ["fail", "pass"], "M03": ["pass", "pass"],
    "M04": ["pass", "na"], "M05": ["error", "fail"], "M06": ["fail", "error"],
    "M07": ["error", "unknown"], "M08": ["unknown", "error"],
    "M09": ["fail", "unknown"], "M10": ["unknown", "fail"],
    "M11": ["unknown", "na"], "M12": ["na", "info"], "M13": ["info", "na"],
    "M14": ["pass", "fail", "pass"], "M15": ["pass", None],
    "M16": ["error", "pass", "fail"],
}
for case, rs in scripts.items():
    for i, r in enumerate(rs):
        rid = "xccdf_org.example_rule_%s_%d" % (case, i)
        exp = "notchecked" if r is None else want[r]
        assert indiv[rid] == exp, (rid, indiv[rid], exp)

expected = {
    "V-M01": "fail",           # PASS loses to FAIL
    "V-M02": "fail",           # ... in either order
    "V-M03": "pass",           # all pass
    "V-M04": "notapplicable",  # PASS loses to notapplicable
    "V-M05": "error",          # ERROR beats FAIL
    "V-M06": "error",
    "V-M07": "error",          # ERROR beats UNKNOWN
    "V-M08": "error",
    "V-M09": "fail",           # FAIL beats UNKNOWN
    "V-M10": "fail",
    "V-M11": "unknown",        # UNKNOWN beats notapplicable
    "V-M12": "notapplicable",  # otherwise the lower enum value
    "V-M13": "notapplicable",
    "V-M14": "fail",           # three-way merge
    "V-M15": "notchecked",     # PASS loses to notchecked
    "V-M16": "error",          # three-way merge
}

d, rrs = ndjson(sys.argv[2])
assert d["stig_viewer_ids"] is True
ids = [r["idref"] for r in rrs]
assert len(ids) == len(set(ids)), "STIG ids must appear once: %r" % ids
assert {r["idref"]: r["result"] for r in rrs} == expected, {r["idref"]: r["result"] for r in rrs}

# XML --stig-viewer export must agree with the JSON (refactor guard)
t = ET.parse(sys.argv[1]).getroot()
ns = "{http://checklists.nist.gov/xccdf/1.2}"
xml_pairs = {}
for r in t.iter(ns + "rule-result"):
    assert r.get("idref") not in xml_pairs, "duplicate STIG id in XML"
    xml_pairs[r.get("idref")] = r.find(ns + "result").text
assert xml_pairs == expected, xml_pairs
PYEOF
