#!/usr/bin/env bash
. $builddir/tests/test_common.sh

set -e
set -o pipefail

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

# Build the expectations: the SCE scripts must really produce the individual
# results (checked on the unmerged --results-json), and the merged result per
# STIG id must be the expected one (checked on --stig-viewer-json; the XML
# --stig-viewer export must agree with it).
raw_args=()
add_raw() {	# add_raw CASE RESULT_OF_RULE_0 RESULT_OF_RULE_1 ...
	local case=$1 i=0; shift
	for r in "$@"; do
		raw_args+=(--result xccdf_org.example_rule_${case}_$i $r)
		i=$((i + 1))
	done
}
add_raw M01 pass fail
add_raw M02 fail pass
add_raw M03 pass pass
add_raw M04 pass notapplicable
add_raw M05 error fail
add_raw M06 fail error
add_raw M07 error unknown
add_raw M08 unknown error
add_raw M09 fail unknown
add_raw M10 unknown fail
add_raw M11 unknown notapplicable
add_raw M12 notapplicable informational
add_raw M13 informational notapplicable
add_raw M14 pass fail pass
add_raw M15 pass notchecked
add_raw M16 error pass fail

merged_args=()
add_merged() {	# add_merged STIG_ID MERGED_RESULT
	merged_args+=(--result $1 $2)
}
add_merged V-M01 fail			# PASS loses to FAIL
add_merged V-M02 fail			# ... in either order
add_merged V-M03 pass			# all pass
add_merged V-M04 notapplicable		# PASS loses to notapplicable
add_merged V-M05 error			# ERROR beats FAIL
add_merged V-M06 error
add_merged V-M07 error			# ERROR beats UNKNOWN
add_merged V-M08 error
add_merged V-M09 fail			# FAIL beats UNKNOWN
add_merged V-M10 fail
add_merged V-M11 unknown		# UNKNOWN beats notapplicable
add_merged V-M12 notapplicable		# otherwise the lower enum value
add_merged V-M13 notapplicable
add_merged V-M14 fail			# three-way merge
add_merged V-M15 notchecked		# PASS loses to notchecked
add_merged V-M16 error			# three-way merge

check="$PREFERRED_PYTHON $srcdir/../API/XCCDF/unittests/xccdf-ndjson-check.py"
$check $tmpdir/results.json --no-stig-viewer-ids --rules 34 "${raw_args[@]}"
$check $tmpdir/stig.json --stig-viewer-ids --rules 16 \
	--stig-ids V-M01,V-M02,V-M03,V-M04,V-M05,V-M06,V-M07,V-M08,V-M09,V-M10,V-M11,V-M12,V-M13,V-M14,V-M15,V-M16 \
	"${merged_args[@]}" --compare-stig-xml $tmpdir/stig.xml
