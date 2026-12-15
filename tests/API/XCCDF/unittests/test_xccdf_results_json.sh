#!/usr/bin/env bash
. $builddir/tests/test_common.sh

set -e
set -o pipefail

# Full validation of exported XCCDF results fails on hosts that report no
# target name (e.g. no /etc/hostname); that is unrelated to the JSON export.
unset OSCAP_FULL_VALIDATION

command -v python3 > /dev/null || exit 255

name=$(basename $0 .sh)
xccdf=$srcdir/${name}.xccdf.xml
tmpdir=$(mktemp -d -t ${name}.XXXXXX)
json=$tmpdir/results.json
stderr=$tmpdir/stderr
trap 'rm -rf "$tmpdir"' EXIT

# Run python snippet against $json (NDJSON). Provides: lines, d (the result
# record), rrs (rule_result records), rr (idref -> rule_result record).
check_json() {
	python3 - "$1" <<PYEOF
import json, sys
raw = open(sys.argv[1], encoding="utf-8").read()
assert raw.endswith("\\n"), "missing trailing newline"
lines = raw.split("\\n")[:-1]
assert all(l.strip() for l in lines), "blank line"
recs = [json.loads(l) for l in lines]   # each line standalone JSON object
assert all(isinstance(r, dict) for r in recs)
d = recs[0]
rrs = recs[1:]
assert d["type"] == "result" and d["format_version"] == 1
assert all(r["type"] == "rule_result" for r in rrs)
assert all(r["result_id"] == d["id"] for r in rrs)
for r in rrs:
    for k in ("profile", "benchmark_id", "start_time", "targets"):
        assert k in r, k
        assert r[k] == d[k], (k, r[k], d[k])
    assert isinstance(r["targets"], list) and r["targets"] == d["targets"]
    assert all(isinstance(t, str) for t in r["targets"])
assert "rule_results" not in d
rr = {r["idref"]: r for r in rrs}
$2
PYEOF
}

# every line must be a standalone JSON object
check_ndjson() {
	while IFS= read -r line; do
		printf '%s' "$line" | python3 -m json.tool > /dev/null
	done < "$1"
}

profile=xccdf_json_profile_1

# --- valid JSON, top-level keys, rule results
$OSCAP xccdf eval --profile $profile --results-json $json $xccdf > /dev/null
check_ndjson $json
check_json $json '
for k in ("id", "benchmark_id", "benchmark_href", "profile", "start_time", "end_time", "test_system",
          "targets", "target_addresses", "target_facts", "scores"):
    assert k in d, k
assert d["profile"] == "'$profile'"
assert d["id"] == "xccdf_org.open-scap_testresult_'$profile'"
assert isinstance(d["targets"], list)
assert isinstance(d["target_addresses"], list)
assert isinstance(d["target_facts"], list)
for fact in d["target_facts"]:
    assert set(fact) == {"name", "value"}
assert d["benchmark_id"] == "xccdf_json_benchmark_1", d["benchmark_id"]
assert d["benchmark_href"]
assert isinstance(d["scores"], list) and len(d["scores"]) == 1
assert d["scores"][0]["system"] == "urn:xccdf:scoring:default"
assert d["start_time"] and d["end_time"]
assert len(rrs) == 4, len(rrs)
assert [r["idref"] for r in rrs] == [
    "xccdf_json_rule_nocheck", "xccdf_json_rule_unsupported",
    "xccdf_json_rule_info", "xccdf_json_rule_unselected"]
for r in rrs:
    for k in ("type", "result_id", "idref", "result", "severity", "weight", "time", "idents", "messages"):
        assert k in r, (r["idref"], k)
    assert isinstance(r["weight"], (int, float))
    assert isinstance(r["idents"], list) and isinstance(r["messages"], list)
    assert r["time"]

r = rr["xccdf_json_rule_nocheck"]
assert r["result"] == "notchecked"
assert r["severity"] == "high"
assert r["weight"] == 2.5
assert r["idents"] == [{"system": "http://cve.mitre.org", "id": "CVE-2020-0001"},
                       {"system": "http://example.com/ids", "id": "ID-2"}]
assert r["messages"] and r["messages"][0]["severity"] == "info"
assert "No candidate" in r["messages"][0]["content"]

r = rr["xccdf_json_rule_unsupported"]
assert r["result"] == "notchecked" and r["severity"] == "low"
assert r["weight"] == 1.0 and r["idents"] == []

r = rr["xccdf_json_rule_info"]
assert r["result"] == "notchecked" and r["severity"] == "info"

r = rr["xccdf_json_rule_unselected"]
assert r["result"] == "notselected" and r["severity"] == "medium"
assert r["messages"] == [] and r["idents"] == []
'

# --- empty rule_results: only the result line is emitted
$OSCAP xccdf eval --results-json $json $srcdir/test_xccdf_results_arf_no_oval.xccdf.xml > /dev/null
check_ndjson $json
[ "$(wc -l < $json | tr -d ' ')" = 1 ]
check_json $json '
assert len(lines) == 1 and rrs == []
'
rm -f $json

# --- omitting the flag creates no file
rm -f $json
$OSCAP xccdf eval --profile $profile $xccdf > /dev/null
[ ! -e $json ]
[ -z "$(ls -A $tmpdir)" ]

# --- default profile (no --profile): all rules notselected, still valid
$OSCAP xccdf eval --results-json $json $xccdf > /dev/null
check_ndjson $json
check_json $json '
assert d["profile"] is None
assert rrs and all(r["result"] == "notselected" for r in rrs)
assert len(lines) == 1 + len(rrs)
'
rm -f $json

# --- combination with --results and --results-arf
res=$tmpdir/results.xml
arf=$tmpdir/arf.xml
$OSCAP xccdf eval --profile $profile --results $res --results-arf $arf --results-json $json $xccdf > /dev/null
[ -s $res ]; [ -s $arf ]; [ -s $json ]
check_ndjson $json
# JSON and XML results must agree on rule results
check_json $json '
import xml.etree.ElementTree as ET
ns = {"x": "http://checklists.nist.gov/xccdf/1.2"}
t = ET.parse("'$res'").getroot()
x = {r.get("idref"): r.find("x:result", ns).text for r in t.findall(".//x:rule-result", ns)}
j = {k: v["result"] for k, v in rr.items()}
assert x == j, (x, j)
assert t.find("x:TestResult", ns).get("id") == d["id"]
'
rm -f $res $arf $json

# --- --results-json together with --report
$OSCAP xccdf eval --profile $profile --report $tmpdir/report.html --results-json $json $xccdf > /dev/null
[ -s $tmpdir/report.html ]; [ -s $json ]
check_ndjson $json
rm -f $tmpdir/report.html $json

# --- an existing file is overwritten
echo "garbage" > $json
$OSCAP xccdf eval --profile $profile --results-json $json $xccdf > /dev/null
check_ndjson $json
rm -f $json

# --- /dev/stdout: NDJSON goes to stdout next to oscap's progress text
$OSCAP xccdf eval --profile $profile --results-json /dev/stdout $xccdf 2> /dev/null | grep '^{"type"' > $json
check_ndjson $json
check_json $json 'assert len(rrs) == 4 and len(lines) == 5'
rm -f $json

# --- symlinked output path: the target receives the NDJSON
echo "old" > $tmpdir/target.json
ln -s $tmpdir/target.json $tmpdir/link.json
$OSCAP xccdf eval --profile $profile --results-json $tmpdir/link.json $xccdf > /dev/null
[ -L $tmpdir/link.json ]
check_ndjson $tmpdir/target.json
check_json $tmpdir/target.json 'assert len(rrs) == 4'
rm -f $tmpdir/target.json $tmpdir/link.json

# --- collisions with other outputs are rejected before anything is written
expect_collision() {
	local opt=$1 first=$2 second=$3
	shift 3
	local rc=0
	$OSCAP xccdf eval --profile $profile "$@" $xccdf > /dev/null 2> $stderr || rc=$?
	[ $rc -eq 1 ]
	grep -q -- "$opt and --results-json must not write to the same file" $stderr
}
shared=$tmpdir/shared.out
for opt in --results --results-arf --report; do
	rm -f $shared
	expect_collision $opt x x $opt $shared --results-json $shared
	[ ! -e $shared ]
	# same with the flags given in the opposite order
	expect_collision $opt x x --results-json $shared $opt $shared
	[ ! -e $shared ]
done
# --stig-viewer too
rm -f $shared
expect_collision --stig-viewer x x --stig-viewer $shared --results-json $shared
[ ! -e $shared ]

# an existing shared file is left untouched
echo "precious" > $shared
expect_collision --results x x --results $shared --results-json $shared
[ "$(cat $shared)" = "precious" ]

# hard link to the same file
ln $shared $tmpdir/hard.out
expect_collision --results x x --results $shared --results-json $tmpdir/hard.out
[ "$(cat $shared)" = "precious" ]
rm -f $shared $tmpdir/hard.out

# --- non-regular files such as /dev/null may be shared
$OSCAP xccdf eval --profile $profile --results /dev/null --results-json /dev/null $xccdf > /dev/null 2> $stderr
! grep -q "must not write to the same file" $stderr

# --- pairs of the old flags are not rejected by this check
rc=0
$OSCAP xccdf eval --skip-valid --profile $profile --results $tmpdir/x.out --report $tmpdir/x.out $xccdf > /dev/null 2> $stderr || rc=$?
! grep -q "must not write to the same file" $stderr
rm -f $tmpdir/x.out

# --- unwritable output path: non-zero exit and an error message
rc=0
$OSCAP xccdf eval --profile $profile --results-json $tmpdir/no/such/dir/out.json $xccdf > /dev/null 2> $stderr || rc=$?
[ $rc -ne 0 ]
grep -q "Could not open '.*out.json' for writing" $stderr
[ ! -e $tmpdir/no ]

# --- --results-json without an argument is an error
rc=0
$OSCAP xccdf eval --results-json > /dev/null 2> $stderr || rc=$?
[ $rc -ne 0 ]

# --- remediate path
$OSCAP xccdf eval --profile $profile --results $tmpdir/r.xml $xccdf > /dev/null
$OSCAP xccdf remediate --skip-valid --results-json $json $tmpdir/r.xml > /dev/null
check_ndjson $json
check_json $json '
assert d["profile"] == "'$profile'"
assert len(rrs) == 4 and len(lines) == 5
'
