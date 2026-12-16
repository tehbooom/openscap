#!/usr/bin/env python3
"""Checks NDJSON written by `oscap xccdf eval --results-json FILE`.

Usage: xccdf-ndjson-check.py FILE [options]

The following is always verified:
  * the file ends with a newline and has no blank lines,
  * every line is a standalone single-line JSON object,
  * line 1 is the "result" record (format_version 1, no "rule_results" key,
    all documented keys present, targets/target_addresses/scores are lists,
    target_facts is a list of {"name", "value"} objects),
  * every following line is a "rule_result" record with all documented
    keys, its result_id equals the result record's id and its profile,
    benchmark_id, start_time and targets equal the result record's.

Options add further expectations (see --help), for example:

  xccdf-ndjson-check.py results.json --rules 4 --profile my_profile \\
      --expect xccdf_rule_1 severity '"high"' \\
      --expect xccdf_rule_1 idents.0.id '"CVE-2020-0001"'

For files written by --stig-viewer-json use --stig-viewer-ids, --stig-ids,
--absent-ids and --compare-stig-xml (the XML written by --stig-viewer in the
same run must contain exactly the same (idref, result) pairs, once each).

Values given to --expect are JSON documents; use JSON escapes (\\uXXXX) to
keep the command line ASCII-only. A PATH is a dotted path into the record
where numeric components index into lists.

Exits with 0 on success and with 1 and a message on stderr otherwise.
"""
from __future__ import print_function

import argparse
import json
import sys
from xml.etree import ElementTree


XCCDF_NS = "{http://checklists.nist.gov/xccdf/1.2}"

RESULT_KEYS = (
    "type", "format_version", "id", "benchmark_id", "benchmark_href",
    "profile", "start_time", "end_time", "test_system", "targets",
    "target_addresses", "target_facts", "scores",
)
RULE_KEYS = (
    "type", "result_id", "profile", "benchmark_id", "start_time", "targets",
    "idref", "result", "severity", "weight", "time", "idents", "messages",
)
DENORMALIZED_KEYS = ("profile", "benchmark_id", "start_time", "targets")
LIST_KEYS_OF_RESULT = ("targets", "target_addresses", "target_facts", "scores")


class CheckFailed(Exception):
    pass


def require(condition, message):
    if not condition:
        raise CheckFailed(message)


class NdjsonResults(object):
    def __init__(self, path):
        self.path = path
        with open(path, "rb") as f:
            raw = f.read().decode("utf-8")
        require(raw.endswith("\n"), "file does not end with a newline")
        self.lines = raw.split("\n")[:-1]
        require(self.lines, "file is empty")
        self.records = []
        for number, line in enumerate(self.lines, 1):
            require(line.strip(), "line %d is blank" % number)
            try:
                record = json.loads(line)
            except ValueError as e:
                raise CheckFailed("line %d is not valid JSON: %s" % (number, e))
            require(isinstance(record, dict),
                    "line %d is not a JSON object" % number)
            self.records.append(record)
        self.result = self.records[0]
        self.rules = self.records[1:]
        self.by_idref = {}
        for r in self.rules:
            self.by_idref.setdefault(r.get("idref"), r)

    def check_structure(self):
        d = self.result
        require(d.get("type") == "result", "line 1 is not of type result")
        require(d.get("format_version") == 1, "format_version is not 1")
        require("rule_results" not in d, "result record has a rule_results key")
        for k in RESULT_KEYS:
            require(k in d, "result record lacks key %r" % k)
        for k in LIST_KEYS_OF_RESULT:
            require(isinstance(d[k], list), "result key %r is not a list" % k)
        require(all(isinstance(t, str) for t in d["targets"]),
                "targets are not all strings")
        for fact in d["target_facts"]:
            require(isinstance(fact, dict) and set(fact) == set(["name", "value"]),
                    "malformed target fact: %r" % (fact,))
        require(d["id"], "empty result id")
        require(d["start_time"] and d["end_time"], "empty start/end time")

        for n, r in enumerate(self.rules, 2):
            require(r.get("type") == "rule_result",
                    "line %d is not of type rule_result" % n)
            for k in RULE_KEYS:
                require(k in r, "line %d lacks key %r" % (n, k))
            require(r["result_id"] == d["id"],
                    "line %d result_id %r != result id %r" % (n, r["result_id"], d["id"]))
            for k in DENORMALIZED_KEYS:
                require(r[k] == d[k], "line %d %s %r != result record's %r" % (n, k, r[k], d[k]))
            require(isinstance(r["targets"], list), "line %d targets not a list" % n)
            require(isinstance(r["weight"], (int, float)), "line %d weight not a number" % n)
            require(isinstance(r["idents"], list), "line %d idents not a list" % n)
            require(isinstance(r["messages"], list), "line %d messages not a list" % n)
            require(r["time"], "line %d has an empty time" % n)

    def rule(self, idref):
        require(idref in self.by_idref, "no rule_result with idref %r" % idref)
        return self.by_idref[idref]

    def lookup(self, idref, path):
        value = self.rule(idref)
        for part in path.split("."):
            if isinstance(value, list):
                value = value[int(part)]
            else:
                require(part in value, "rule %r has no %r (at %r)" % (idref, path, part))
                value = value[part]
        return value


def results_by_idref_from_xml(path):
    root = ElementTree.parse(path).getroot()
    result = root if root.tag == XCCDF_NS + "TestResult" else root.find(XCCDF_NS + "TestResult")
    require(result is not None, "no TestResult in %s" % path)
    pairs = {}
    for rr in result.iter(XCCDF_NS + "rule-result"):
        pairs[rr.get("idref")] = rr.find(XCCDF_NS + "result").text
    return result.get("id"), pairs


def stig_pairs_from_xml(path):
    """Returns the (idref, result) pairs of a --stig-viewer XML file."""
    root = ElementTree.parse(path).getroot()
    result = root if root.tag == XCCDF_NS + "TestResult" else root.find(XCCDF_NS + "TestResult")
    require(result is not None, "no TestResult in %s" % path)
    pairs = []
    for rr in result.iter(XCCDF_NS + "rule-result"):
        pairs.append((rr.get("idref"), rr.find(XCCDF_NS + "result").text))
    return pairs


def make_parser():
    p = argparse.ArgumentParser(description="Check XCCDF results NDJSON")
    p.add_argument("file")
    p.add_argument("--rules", type=int, metavar="N",
                   help="exactly N rule_result lines (and N+1 lines in total)")
    p.add_argument("--result-id", metavar="ID", help="expected result id")
    p.add_argument("--profile", metavar="ID", help="expected profile")
    p.add_argument("--no-profile", action="store_true", help="profile must be null")
    p.add_argument("--benchmark-id", metavar="ID")
    p.add_argument("--benchmark-href-suffix", metavar="SUFFIX",
                   help="benchmark_href must end with SUFFIX")
    p.add_argument("--default-score", action="store_true",
                   help="exactly one score, of the default scoring system")
    p.add_argument("--rule-order", metavar="ID,ID,...",
                   help="the idrefs of the rule_result lines, in order")
    p.add_argument("--all-results", metavar="RESULT",
                   help="every rule_result must have this result")
    p.add_argument("--result", nargs=2, action="append", default=[],
                   metavar=("IDREF", "RESULT"), help="result of one rule")
    p.add_argument("--expect", nargs=3, action="append", default=[],
                   metavar=("IDREF", "PATH", "JSON"),
                   help="value at PATH of rule IDREF equals the JSON document")
    p.add_argument("--contains", nargs=3, action="append", default=[],
                   metavar=("IDREF", "PATH", "TEXT"),
                   help="string value at PATH contains TEXT")
    p.add_argument("--stig-viewer-ids", action="store_true",
                   help="result record has stig_viewer_ids true and every rule_result "
                        "has an xccdf_idref")
    p.add_argument("--no-stig-viewer-ids", action="store_true",
                   help="stig_viewer_ids must be absent or false")
    p.add_argument("--stig-ids", metavar="ID,ID,...",
                   help="the set of idrefs; each must appear exactly once")
    p.add_argument("--absent-ids", metavar="ID,ID,...",
                   help="none of these may appear as idref or xccdf_idref")
    p.add_argument("--no-idref-prefix", metavar="PREFIX",
                   help="no idref may start with PREFIX")
    p.add_argument("--xccdf-idref-in", nargs=2, action="append", default=[],
                   metavar=("IDREF", "ID,ID,..."),
                   help="xccdf_idref of rule IDREF is one of the listed ids")
    p.add_argument("--xccdf-idref-count", nargs=2, action="append", default=[],
                   metavar=("XCCDF_IDREF", "N"),
                   help="exactly N lines have this xccdf_idref")
    p.add_argument("--all-results-in", metavar="RESULT,RESULT,...",
                   help="every rule_result has one of these results")
    p.add_argument("--compare-stig-xml", metavar="FILE",
                   help="--stig-viewer XML with the same (idref, result) pairs, "
                        "once each and at least one")
    p.add_argument("--compare-xml", metavar="FILE",
                   help="XCCDF results XML whose rule results and TestResult id "
                        "must agree with the NDJSON")
    return p


def run(args):
    nd = NdjsonResults(args.file)
    nd.check_structure()
    d = nd.result

    if args.rules is not None:
        require(len(nd.rules) == args.rules,
                "expected %d rule results, got %d" % (args.rules, len(nd.rules)))
        require(len(nd.lines) == args.rules + 1, "line count != rules + 1")
    if args.result_id is not None:
        require(d["id"] == args.result_id, "id %r != %r" % (d["id"], args.result_id))
    if args.profile is not None:
        require(d["profile"] == args.profile, "profile %r != %r" % (d["profile"], args.profile))
    if args.no_profile:
        require(d["profile"] is None, "profile is %r, expected null" % (d["profile"],))
    if args.benchmark_id is not None:
        require(d["benchmark_id"] == args.benchmark_id,
                "benchmark_id %r != %r" % (d["benchmark_id"], args.benchmark_id))
    if args.benchmark_href_suffix is not None:
        require((d["benchmark_href"] or "").endswith(args.benchmark_href_suffix),
                "benchmark_href %r lacks suffix" % (d["benchmark_href"],))
    if args.default_score:
        require(len(d["scores"]) == 1, "expected exactly one score")
        require(d["scores"][0].get("system") == "urn:xccdf:scoring:default",
                "unexpected scoring system")
    if args.rule_order is not None:
        ids = [r["idref"] for r in nd.rules]
        require(ids == args.rule_order.split(","), "rule order is %r" % (ids,))
    if args.all_results is not None:
        require(nd.rules, "no rule results to check")
        for r in nd.rules:
            require(r["result"] == args.all_results,
                    "rule %r has result %r, expected %r" % (r["idref"], r["result"], args.all_results))
    for idref, result in args.result:
        got = nd.rule(idref)["result"]
        require(got == result, "rule %r result %r != %r" % (idref, got, result))
    for idref, path, text in args.expect:
        got = nd.lookup(idref, path)
        want = json.loads(text)
        require(got == want, "rule %r %s is %r, expected %r" % (idref, path, got, want))
    for idref, path, text in args.contains:
        got = nd.lookup(idref, path)
        require(isinstance(got, str) and text in got,
                "rule %r %s is %r, does not contain %r" % (idref, path, got, text))
    if args.stig_viewer_ids:
        require(d.get("stig_viewer_ids") is True, "stig_viewer_ids is not true")
        for r in nd.rules:
            require(r.get("xccdf_idref"), "rule %r lacks xccdf_idref" % (r["idref"],))
    if args.no_stig_viewer_ids:
        require(not d.get("stig_viewer_ids", False), "stig_viewer_ids is set")
    if args.stig_ids is not None:
        ids = [r["idref"] for r in nd.rules]
        require(len(ids) == len(set(ids)), "an idref appears more than once: %r" % (ids,))
        require(sorted(ids) == sorted(args.stig_ids.split(",")), "idrefs are %r" % (sorted(ids),))
    if args.absent_ids:
        bad = set(args.absent_ids.split(",")) & set(
            [r["idref"] for r in nd.rules] + [r.get("xccdf_idref") for r in nd.rules])
        require(not bad, "ids that must be absent are present: %r" % (sorted(bad),))
    if args.no_idref_prefix is not None:
        for r in nd.rules:
            require(not r["idref"].startswith(args.no_idref_prefix),
                    "idref %r starts with %r" % (r["idref"], args.no_idref_prefix))
    for idref, allowed in args.xccdf_idref_in:
        got = nd.rule(idref).get("xccdf_idref")
        require(got in allowed.split(","), "rule %r xccdf_idref %r not in %s" % (idref, got, allowed))
    for xid, count in args.xccdf_idref_count:
        got = len([r for r in nd.rules if r.get("xccdf_idref") == xid])
        require(got == int(count), "%r appears on %d lines, expected %s" % (xid, got, count))
    if args.all_results_in is not None:
        allowed = args.all_results_in.split(",")
        for r in nd.rules:
            require(r["result"] in allowed, "rule %r result %r not in %r" % (r["idref"], r["result"], allowed))
    if args.compare_stig_xml:
        xml_pairs = stig_pairs_from_xml(args.compare_stig_xml)
        require(xml_pairs, "no rule-results in the STIG viewer XML")
        require(len(set(p[0] for p in xml_pairs)) == len(xml_pairs), "duplicate STIG id in XML")
        json_pairs = [(r["idref"], r["result"]) for r in nd.rules]
        require(sorted(xml_pairs) == sorted(json_pairs),
                "XML %r != JSON %r" % (sorted(xml_pairs), sorted(json_pairs)))
    if args.compare_xml:
        xml_id, xml_pairs = results_by_idref_from_xml(args.compare_xml)
        require(xml_id == d["id"], "TestResult id %r != %r" % (xml_id, d["id"]))
        json_pairs = dict((r["idref"], r["result"]) for r in nd.rules)
        require(xml_pairs == json_pairs, "XML %r != JSON %r" % (xml_pairs, json_pairs))


def main():
    args = make_parser().parse_args()
    try:
        run(args)
    except CheckFailed as e:
        print("%s: %s" % (args.file, e), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
