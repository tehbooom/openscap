#!/usr/bin/env bash
. $builddir/tests/test_common.sh

set -e
set -o pipefail

# Full validation of exported XCCDF results fails on hosts that report no
# target name (e.g. no /etc/hostname); that is unrelated to the JSON export.
unset OSCAP_FULL_VALIDATION

name=$(basename $0 .sh)
xccdf=$srcdir/${name}.xccdf.xml
tmpdir=$(mktemp -d -t ${name}.XXXXXX)
json=$tmpdir/results.json
stderr=$tmpdir/stderr
trap 'rm -rf "$tmpdir"' EXIT

# Validates the NDJSON structure (see xccdf-ndjson-check.py) plus any extra
# expectations given as arguments.
check_json() {
	"$PREFERRED_PYTHON" "$srcdir/xccdf-ndjson-check.py" "$@"
}

profile=xccdf_json_profile_1

# --- valid JSON, top-level keys, rule results
$OSCAP xccdf eval --profile $profile --results-json $json $xccdf > /dev/null
nocheck=xccdf_json_rule_nocheck
check_json $json --rules 4 --default-score \
	--profile $profile \
	--result-id xccdf_org.open-scap_testresult_$profile \
	--benchmark-id xccdf_json_benchmark_1 \
	--benchmark-href-suffix test_xccdf_results_json.xccdf.xml \
	--rule-order xccdf_json_rule_nocheck,xccdf_json_rule_unsupported,xccdf_json_rule_info,xccdf_json_rule_unselected \
	--result $nocheck notchecked \
	--expect $nocheck severity '"high"' \
	--expect $nocheck weight 2.5 \
	--expect $nocheck idents '[{"system": "http://cve.mitre.org", "id": "CVE-2020-0001"}, {"system": "http://example.com/ids", "id": "ID-2"}]' \
	--expect $nocheck messages.0.severity '"info"' \
	--contains $nocheck messages.0.content "No candidate" \
	--result xccdf_json_rule_unsupported notchecked \
	--expect xccdf_json_rule_unsupported severity '"low"' \
	--expect xccdf_json_rule_unsupported weight 1.0 \
	--expect xccdf_json_rule_unsupported idents '[]' \
	--result xccdf_json_rule_info notchecked \
	--expect xccdf_json_rule_info severity '"info"' \
	--result xccdf_json_rule_unselected notselected \
	--expect xccdf_json_rule_unselected severity '"medium"' \
	--expect xccdf_json_rule_unselected messages '[]' \
	--expect xccdf_json_rule_unselected idents '[]'

# --- empty rule_results: only the result line is emitted
$OSCAP xccdf eval --results-json $json $srcdir/test_xccdf_results_arf_no_oval.xccdf.xml > /dev/null
[ "$(wc -l < $json | tr -d ' ')" = 1 ]
check_json $json --rules 0
rm -f $json

# --- omitting the flag creates no file
rm -f $json
$OSCAP xccdf eval --profile $profile $xccdf > /dev/null
[ ! -e $json ]
[ -z "$(ls -A $tmpdir)" ]

# --- default profile (no --profile): all rules notselected, still valid
$OSCAP xccdf eval --results-json $json $xccdf > /dev/null
check_json $json --no-profile --all-results notselected
[ "$(wc -l < $json | tr -d ' ')" -gt 1 ]
rm -f $json

# --- combination with --results and --results-arf
res=$tmpdir/results.xml
arf=$tmpdir/arf.xml
$OSCAP xccdf eval --profile $profile --results $res --results-arf $arf --results-json $json $xccdf > /dev/null
[ -s $res ]; [ -s $arf ]; [ -s $json ]
# JSON and XML results must agree on rule results
check_json $json --rules 4 --compare-xml $res
rm -f $res $arf $json

# --- --results-json together with --report
$OSCAP xccdf eval --profile $profile --report $tmpdir/report.html --results-json $json $xccdf > /dev/null
[ -s $tmpdir/report.html ]; [ -s $json ]
check_json $json
rm -f $tmpdir/report.html $json

# --- an existing file is overwritten
echo "garbage" > $json
$OSCAP xccdf eval --profile $profile --results-json $json $xccdf > /dev/null
check_json $json
rm -f $json

# --- /dev/stdout: NDJSON goes to stdout next to oscap's progress text
$OSCAP xccdf eval --profile $profile --results-json /dev/stdout $xccdf 2> /dev/null | grep '^{"type"' > $json
check_json $json --rules 4
rm -f $json

# --- "-" is the standard output, like for the XML exports
$OSCAP xccdf eval --profile $profile --results-json - $xccdf 2> /dev/null | grep '^{"type"' > $json
check_json $json --rules 4
[ ! -e ./- ]
rm -f $json

# --- symlinked output path: the target receives the NDJSON
echo "old" > $tmpdir/target.json
ln -s $tmpdir/target.json $tmpdir/link.json
$OSCAP xccdf eval --profile $profile --results-json $tmpdir/link.json $xccdf > /dev/null
[ -L $tmpdir/link.json ]
check_json $tmpdir/target.json --rules 4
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
grep -q "Could not open output file '.*out.json'" $stderr
[ ! -e $tmpdir/no ]

# --- --results-json without an argument is an error
rc=0
$OSCAP xccdf eval --results-json > /dev/null 2> $stderr || rc=$?
[ $rc -ne 0 ]

# --- remediate path
$OSCAP xccdf eval --profile $profile --results $tmpdir/r.xml $xccdf > /dev/null
$OSCAP xccdf remediate --skip-valid --results-json $json $tmpdir/r.xml > /dev/null
check_json $json --rules 4 --profile $profile
