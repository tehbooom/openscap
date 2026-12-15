#!/usr/bin/env bash
. $builddir/tests/test_common.sh

set -e
set -o pipefail

command -v python3 > /dev/null || exit 255

# Full validation of exported results fails on hosts that report no target
# name (e.g. no /etc/hostname); that is unrelated to this test.
unset OSCAP_FULL_VALIDATION

name=$(basename $0 .sh)
xccdf=$srcdir/${name}.xccdf.xml
tmpdir=$(mktemp -d -t ${name}.XXXXXX)
sjson=$tmpdir/stig.json
rjson=$tmpdir/results.json
sxml=$tmpdir/stig.xml
stderr=$tmpdir/stderr
trap 'rm -rf "$tmpdir"' EXIT
profile=xccdf_org.example_profile_stigjson

# Parse NDJSON file $1 (each line must be a standalone object) and run python
# snippet $2 with: lines, d (result record), rrs (rule_result records).
check_json() {
	python3 - "$1" <<PYEOF
import json, sys
raw = open(sys.argv[1], encoding="utf-8").read()
assert raw.endswith("\\n")
lines = raw.split("\\n")[:-1]
assert lines and all(l.strip() for l in lines)
recs = [json.loads(l) for l in lines]
d, rrs = recs[0], recs[1:]
assert d["type"] == "result" and d["format_version"] == 1
assert all(r["type"] == "rule_result" for r in rrs)
assert all(r["result_id"] == d["id"] for r in rrs)
$2
PYEOF
}

# --- --stig-viewer-json alone
$OSCAP xccdf eval --profile $profile --stig-viewer-json $sjson $xccdf > /dev/null
check_json $sjson '
assert d["stig_viewer_ids"] is True
assert d["profile"] == "'$profile'"
ids = [r["idref"] for r in rrs]
# every STIG id exactly once; the shared id V-2000 is merged into one line
assert sorted(ids) == ["V-1001", "V-2000", "V-3001", "V-3002", "V-4001", "V-5001", "V-6001"], ids
assert len(lines) == 1 + len(rrs)
byid = {r["idref"]: r for r in rrs}
# original ids preserved
exp = {
    "V-1001": "xccdf_org.example_rule_single",
    "V-3001": "xccdf_org.example_rule_two",
    "V-3002": "xccdf_org.example_rule_two",
    "V-4001": "xccdf_org.example_rule_href3",
    "V-5001": "xccdf_org.example_rule_href1",
    "V-6001": "xccdf_org.example_rule_otherref",
}
for k, v in exp.items():
    assert byid[k]["xccdf_idref"] == v, (k, byid[k]["xccdf_idref"])
assert byid["V-2000"]["xccdf_idref"] in ("xccdf_org.example_rule_shared_a", "xccdf_org.example_rule_shared_b")
# omitted: rule without STIG reference and non-STIG reference titles
xids = {r["xccdf_idref"] for r in rrs}
assert "xccdf_org.example_rule_nostig" not in xids
assert not {"V-9999", "V-9998"} & set(ids)
# no original rule id leaks into idref
assert not any(i.startswith("xccdf_") for i in ids)
# the two-reference rule yields two lines
assert [r["xccdf_idref"] for r in rrs].count("xccdf_org.example_rule_two") == 2
for r in rrs:
    for k in ("idref", "xccdf_idref", "result", "severity", "weight", "time", "idents", "messages"):
        assert k in r, (r["idref"], k)
    assert r["result"] in ("notchecked", "notselected")
assert byid["V-1001"]["severity"] == "high" and byid["V-1001"]["result"] == "notchecked"
'

# --- plain --results-json does not use STIG ids
$OSCAP xccdf eval --profile $profile --results-json $rjson $xccdf > /dev/null
check_json $rjson '
assert not d.get("stig_viewer_ids", False)
assert len(rrs) == 8
assert all(r["idref"].startswith("xccdf_org.example_rule_") for r in rrs)
'
rm -f $rjson $sjson

# --- both JSON flags together, plus the XML STIG viewer export (refactor guard)
$OSCAP xccdf eval --profile $profile --stig-viewer $sxml --stig-viewer-json $sjson --results-json $rjson $xccdf > /dev/null
[ -s $sxml ]
check_json $rjson 'assert len(rrs) == 8 and not d.get("stig_viewer_ids", False)'
python3 - $sxml $sjson <<'PYEOF'
import json, sys
import xml.etree.ElementTree as ET
ns = {"x": "http://checklists.nist.gov/xccdf/1.2"}
t = ET.parse(sys.argv[1]).getroot()
if t.tag.endswith("Benchmark"):
    t = t.find("x:TestResult", ns)
xml_pairs = sorted((r.get("idref"), r.find("x:result", ns).text) for r in t.findall("x:rule-result", ns))
recs = [json.loads(l) for l in open(sys.argv[2], encoding="utf-8").read().split("\n")[:-1]]
json_pairs = sorted((r["idref"], r["result"]) for r in recs[1:])
assert xml_pairs, "no rule-results in the STIG viewer XML"
assert xml_pairs == json_pairs, (xml_pairs, json_pairs)
# XML has one rule-result per STIG id, i.e. no duplicates either
assert len({p[0] for p in xml_pairs}) == len(xml_pairs)
PYEOF
rm -f $sxml $sjson $rjson

# --- unwritable output path
rc=0
$OSCAP xccdf eval --profile $profile --stig-viewer-json $tmpdir/no/such/dir/out.json $xccdf > /dev/null 2> $stderr || rc=$?
[ $rc -ne 0 ]
grep -q "out.json" $stderr
[ ! -e $tmpdir/no ]

# --- missing argument
rc=0
$OSCAP xccdf eval --stig-viewer-json > /dev/null 2> $stderr || rc=$?
[ $rc -ne 0 ]

# --- no flag, no file
$OSCAP xccdf eval --profile $profile $xccdf > /dev/null
[ ! -e $sjson ]

# --- remediate path
$OSCAP xccdf eval --profile $profile --results $tmpdir/r.xml $xccdf > /dev/null
$OSCAP xccdf remediate --skip-valid --stig-viewer-json $sjson $tmpdir/r.xml > /dev/null
check_json $sjson '
assert d["stig_viewer_ids"] is True
assert sorted(r["idref"] for r in rrs) == ["V-1001", "V-2000", "V-3001", "V-3002", "V-4001", "V-5001", "V-6001"]
'

# --- STIG references with a missing, empty or whitespace-only title are ignored (no crash)
notitle=$srcdir/${name}_notitle.xccdf.xml
$OSCAP xccdf eval --profile xccdf_org.example_profile_notitle --stig-viewer $sxml --stig-viewer-json $sjson $notitle > /dev/null
check_json $sjson '
assert [r["idref"] for r in rrs] == ["V-7001"], [r["idref"] for r in rrs]
assert rrs[0]["xccdf_idref"] == "xccdf_org.example_rule_ok"
'
python3 - $sxml <<'PYEOF'
import sys
import xml.etree.ElementTree as ET
ns = {"x": "http://checklists.nist.gov/xccdf/1.2"}
t = ET.parse(sys.argv[1]).getroot()
ids = [r.get("idref") for r in t.iter("{http://checklists.nist.gov/xccdf/1.2}rule-result")]
assert ids == ["V-7001"], ids
PYEOF
# each export on its own as well
$OSCAP xccdf eval --profile xccdf_org.example_profile_notitle --stig-viewer $tmpdir/only.xml $notitle > /dev/null
$OSCAP xccdf eval --profile xccdf_org.example_profile_notitle --stig-viewer-json $tmpdir/only.json $notitle > /dev/null
rm -f $sxml $sjson $tmpdir/only.xml $tmpdir/only.json

# --- /dev/stdout
$OSCAP xccdf eval --profile $profile --stig-viewer-json /dev/stdout $xccdf 2> /dev/null | grep '^{"type"' > $sjson
check_json $sjson '
assert d["stig_viewer_ids"] is True and len(rrs) == 7
'
rm -f $sjson

# --- output path collisions involving --stig-viewer-json / --results-json
expect_collision() {
	local rc=0
	local msg=$1; shift
	$OSCAP xccdf eval --profile $profile "$@" $xccdf > /dev/null 2> $stderr || rc=$?
	[ $rc -eq 1 ]
	grep -q -- "$msg" $stderr
}
shared=$tmpdir/shared.out
for other in --results --results-arf --report --stig-viewer --results-json; do
	rm -f $shared
	expect_collision "$other and --stig-viewer-json must not write to the same file" $other $shared --stig-viewer-json $shared
	[ ! -e $shared ]
	expect_collision "$other and --stig-viewer-json must not write to the same file" --stig-viewer-json $shared $other $shared
	[ ! -e $shared ]
done
# the message names both options, whichever the order they were given in
rm -f $shared
expect_collision "must not write to the same file" --results-json $shared --stig-viewer-json $shared
[ ! -e $shared ]
# existing file untouched, hard link detected
echo precious > $shared
ln $shared $tmpdir/hard.out
expect_collision "--results and --stig-viewer-json must not write to the same file" --results $shared --stig-viewer-json $tmpdir/hard.out
expect_collision "must not write to the same file" --results-json $shared --stig-viewer-json $tmpdir/hard.out
[ "$(cat $shared)" = precious ]
rm -f $shared $tmpdir/hard.out
# /dev/null may be shared
$OSCAP xccdf eval --profile $profile --stig-viewer-json /dev/null --results-json /dev/null $xccdf > /dev/null 2> $stderr
! grep -q "must not write to the same file" $stderr
