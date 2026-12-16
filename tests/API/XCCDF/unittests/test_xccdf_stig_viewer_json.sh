#!/usr/bin/env bash
. $builddir/tests/test_common.sh

set -e
set -o pipefail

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

# Validates the NDJSON structure (see xccdf-ndjson-check.py) plus any extra
# expectations given as arguments.
check_json() {
	"$PREFERRED_PYTHON" "$srcdir/xccdf-ndjson-check.py" "$@"
}

all_ids=V-1001,V-2000,V-3001,V-3002,V-4001,V-5001,V-6001

# --- --stig-viewer-json alone
$OSCAP xccdf eval --profile $profile --stig-viewer-json $sjson $xccdf > /dev/null
check_json $sjson --stig-viewer-ids --profile $profile --rules 7 \
	--stig-ids $all_ids \
	--all-results-in notchecked,notselected \
	--expect V-1001 severity '"high"' --result V-1001 notchecked \
	--expect V-1001 xccdf_idref '"xccdf_org.example_rule_single"' \
	--expect V-3001 xccdf_idref '"xccdf_org.example_rule_two"' \
	--expect V-3002 xccdf_idref '"xccdf_org.example_rule_two"' \
	--expect V-4001 xccdf_idref '"xccdf_org.example_rule_href3"' \
	--expect V-5001 xccdf_idref '"xccdf_org.example_rule_href1"' \
	--expect V-6001 xccdf_idref '"xccdf_org.example_rule_otherref"' \
	--xccdf-idref-in V-2000 xccdf_org.example_rule_shared_a,xccdf_org.example_rule_shared_b \
	--absent-ids xccdf_org.example_rule_nostig,V-9999,V-9998 \
	--no-idref-prefix xccdf_ \
	--xccdf-idref-count xccdf_org.example_rule_two 2

# --- plain --results-json does not use STIG ids
$OSCAP xccdf eval --profile $profile --results-json $rjson $xccdf > /dev/null
check_json $rjson --no-stig-viewer-ids --rules 8 --absent-ids V-1001,V-2000
rm -f $rjson $sjson

# --- both JSON flags together, plus the XML STIG viewer export (refactor guard)
$OSCAP xccdf eval --profile $profile --stig-viewer $sxml --stig-viewer-json $sjson --results-json $rjson $xccdf > /dev/null
[ -s $sxml ]
check_json $rjson --rules 8 --no-stig-viewer-ids
check_json $sjson --stig-viewer-ids --rules 7 --compare-stig-xml $sxml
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
check_json $sjson --stig-viewer-ids --stig-ids $all_ids

# --- STIG references with a missing, empty or whitespace-only title are ignored (no crash)
notitle=$srcdir/${name}_notitle.xccdf.xml
$OSCAP xccdf eval --profile xccdf_org.example_profile_notitle --stig-viewer $sxml --stig-viewer-json $sjson $notitle > /dev/null
check_json $sjson --stig-viewer-ids --rules 1 --stig-ids V-7001 \
	--expect V-7001 xccdf_idref '"xccdf_org.example_rule_ok"' \
	--compare-stig-xml $sxml
# each export on its own as well
$OSCAP xccdf eval --profile xccdf_org.example_profile_notitle --stig-viewer $tmpdir/only.xml $notitle > /dev/null
$OSCAP xccdf eval --profile xccdf_org.example_profile_notitle --stig-viewer-json $tmpdir/only.json $notitle > /dev/null
rm -f $sxml $sjson $tmpdir/only.xml $tmpdir/only.json

# --- /dev/stdout
$OSCAP xccdf eval --profile $profile --stig-viewer-json /dev/stdout $xccdf 2> /dev/null | grep '^{"type"' > $sjson
check_json $sjson --stig-viewer-ids --rules 7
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
