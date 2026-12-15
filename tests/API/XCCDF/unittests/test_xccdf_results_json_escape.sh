#!/usr/bin/env bash
. $builddir/tests/test_common.sh

set -e
set -o pipefail

unset OSCAP_FULL_VALIDATION

command -v python3 > /dev/null || exit 255

name=$(basename $0 .sh)
xccdf=$srcdir/${name}.xccdf.xml
tmpdir=$(mktemp -d -t ${name}.XXXXXX)
json=$tmpdir/results.json
trap 'rm -rf "$tmpdir"' EXIT

# The fixture deliberately uses ids that are invalid per the XCCDF schema
# (quotes, backslash, tab), hence --skip-valid.
$OSCAP xccdf eval --skip-valid --profile 'xccdf_json_prof"q\b' --results-json $json $xccdf > /dev/null
# NDJSON: every line is a standalone JSON object
while IFS= read -r line; do
	printf '%s' "$line" | python3 -m json.tool > /dev/null
done < $json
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

python3 - $json <<'PYEOF'
import json, sys
lines = open(sys.argv[1], encoding="utf-8").read().split("\n")
assert lines[-1] == "" and len(lines) == 3, len(lines)
d = json.loads(lines[0])
r = json.loads(lines[1])
assert d["type"] == "result" and r["type"] == "rule_result"
assert d["profile"] == 'xccdf_json_prof"q\\b', d["profile"]
assert r["result_id"] == d["id"]
assert r["profile"] == d["profile"] == 'xccdf_json_prof"q\\b', r["profile"]
assert r["benchmark_id"] == d["benchmark_id"]
assert r["start_time"] == d["start_time"]
assert isinstance(r["targets"], list) and r["targets"] == d["targets"]
assert r["idref"] == 'xccdf_json_rule_"q"\\back\ttab', r["idref"]
i = r["idents"][0]
assert i["system"] == 'http://example.com/"sys"\\', i["system"]
assert i["id"] == 'say "hi" \\ back\nsecond line\ttab \rcr caf\u00e9 \u4e2d\u6587 \U0001F600', repr(i["id"])
PYEOF
