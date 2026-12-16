#!/usr/bin/env bash
. $builddir/tests/test_common.sh

set -e
set -o pipefail

unset OSCAP_FULL_VALIDATION

name=$(basename $0 .sh)
xccdf=$srcdir/${name}.xccdf.xml
tmpdir=$(mktemp -d -t ${name}.XXXXXX)
json=$tmpdir/results.json
trap 'rm -rf "$tmpdir"' EXIT

# The fixture deliberately uses ids that are invalid per the XCCDF schema
# (quotes, backslash, tab), hence --skip-valid.
$OSCAP xccdf eval --skip-valid --profile 'xccdf_json_prof"q\b' --results-json $json $xccdf > /dev/null
check="$PREFERRED_PYTHON $srcdir/xccdf-ndjson-check.py"
profile_id='xccdf_json_prof"q\b'
rule_id=$'xccdf_json_rule_"q"\\back\ttab'

# NDJSON: exactly two standalone JSON lines (result + one rule_result); the
# escaped profile round-trips on both, and so do the rule id and the ident
# (quotes, backslashes, tab, CR, LF, accents, CJK, emoji as a surrogate pair).
$check $json --rules 1 --profile "$profile_id" --rule-order "$rule_id" \
	--expect "$rule_id" profile '"xccdf_json_prof\"q\\b"' \
	--expect "$rule_id" idents.0.system '"http://example.com/\"sys\"\\"' \
	--expect "$rule_id" idents.0.id '"say \"hi\" \\ back\nsecond line\ttab \rcr caf\u00e9 \u4e2d\u6587 \ud83d\ude00"'
[ "$(wc -l < $json | tr -d ' ')" = 2 ]

# The raw file must contain the escaped forms
grep -qF '"profile":"xccdf_json_prof\"q\\b"' $json
# the escaped profile appears on both the result line and the rule line
[ "$(grep -cF '"profile":"xccdf_json_prof\"q\\b"' $json)" = 2 ]
grep -qF '"idref":"xccdf_json_rule_\"q\"\\back\ttab"' $json
grep -qF '\"hi\" \\ back\nsecond line\ttab \rcr' $json
# No raw tab/CR may leak into the output (LF is the record separator only).
if LC_ALL=C grep -q "$(printf '[\t\r]')" $json; then
	echo "raw tab/CR in JSON output"; exit 1
fi
