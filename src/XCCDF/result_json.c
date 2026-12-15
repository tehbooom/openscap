/*
 * Copyright 2026 Red Hat Inc., Durham, North Carolina.
 * All Rights Reserved.
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA
 */

/*
 * NDJSON export of an XCCDF TestResult.
 *
 * The first line is a "result" record (metadata, target, scores), every
 * following line is one "rule_result" record. Records are streamed straight to
 * the file, so memory use does not depend on the number of rule results.
 */

#ifdef HAVE_CONFIG_H
#include <config.h>
#endif

#include <errno.h>
#include <math.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#ifdef OS_WINDOWS
#include <io.h>
#else
#include <unistd.h>
#endif

#include "common/list.h"
#include "common/util.h"
#include "common/_error.h"
#include "public/xccdf_benchmark.h"
#include "XCCDF/xccdf_impl.h"

#define JSON_FORMAT_VERSION 1

/* Tracks whether a separator is needed before the next member of an object or array */
struct json_scope {
	FILE *f;
	bool first;
};

/* Length of the valid UTF-8 sequence at p, or 0 if the bytes are not valid UTF-8 */
static int _utf8_seq_len(const unsigned char *p)
{
	if (p[0] < 0x80)
		return 1;
	int len;
	unsigned int cp;
	if (p[0] >= 0xC2 && p[0] <= 0xDF) { len = 2; cp = p[0] & 0x1F; }
	else if (p[0] >= 0xE0 && p[0] <= 0xEF) { len = 3; cp = p[0] & 0x0F; }
	else if (p[0] >= 0xF0 && p[0] <= 0xF4) { len = 4; cp = p[0] & 0x07; }
	else return 0;
	for (int i = 1; i < len; i++) {
		if ((p[i] & 0xC0) != 0x80)
			return 0;
		cp = (cp << 6) | (p[i] & 0x3F);
	}
	if ((len == 3 && (cp < 0x800 || (cp >= 0xD800 && cp <= 0xDFFF))) ||
	    (len == 4 && (cp < 0x10000 || cp > 0x10FFFF)))
		return 0;
	return len;
}

/* Writes s as a JSON string; NULL becomes null, invalid UTF-8 becomes U+FFFD */
static void _json_string(FILE *f, const char *s)
{
	if (s == NULL) {
		fputs("null", f);
		return;
	}
	fputc('"', f);
	const unsigned char *p = (const unsigned char *) s;
	while (*p) {
		/* write the longest run that needs no escaping with a single call */
		const unsigned char *run = p;
		int len;
		while (*p >= 0x20 && *p != '"' && *p != '\\' && (len = _utf8_seq_len(p)) > 0)
			p += len;
		if (p > run)
			fwrite(run, 1, p - run, f);
		if (*p == '\0')
			break;
		switch (*p) {
			case '"':  fputs("\\\"", f); break;
			case '\\': fputs("\\\\", f); break;
			case '\n': fputs("\\n", f); break;
			case '\r': fputs("\\r", f); break;
			case '\t': fputs("\\t", f); break;
			default:
				if (*p < 0x20)
					fprintf(f, "\\u%04x", *p);
				else
					fputs("\xEF\xBF\xBD", f);
		}
		p++;
	}
	fputc('"', f);
}

/* Locale-independent number output; NaN/inf are not valid JSON so they become null */
static void _json_number(FILE *f, double value)
{
	if (!isfinite(value)) {
		fputs("null", f);
		return;
	}
	char buf[64];
	snprintf(buf, sizeof(buf), "%.9g", value);
	for (char *c = buf; *c; c++) {
		if (*c == ',')
			*c = '.';
	}
	fputs(buf, f);
}

static void _separate(struct json_scope *s)
{
	if (!s->first)
		fputc(',', s->f);
	s->first = false;
}

static void _obj_begin(struct json_scope *o, FILE *f)
{
	o->f = f;
	o->first = true;
	fputc('{', f);
}

static void _obj_end(struct json_scope *o)
{
	fputc('}', o->f);
}

/* Starts member "name"; the caller then writes the value to the returned stream */
static FILE *_obj_member(struct json_scope *o, const char *name)
{
	_separate(o);
	_json_string(o->f, name);
	fputc(':', o->f);
	return o->f;
}

static void _obj_string(struct json_scope *o, const char *name, const char *value)
{
	_json_string(_obj_member(o, name), value);
}

static void _obj_number(struct json_scope *o, const char *name, double value)
{
	_json_number(_obj_member(o, name), value);
}

static void _obj_bool(struct json_scope *o, const char *name, bool value)
{
	fputs(value ? "true" : "false", _obj_member(o, name));
}

static void _obj_int(struct json_scope *o, const char *name, int value)
{
	fprintf(_obj_member(o, name), "%d", value);
}

static void _arr_begin(struct json_scope *a, FILE *f)
{
	a->f = f;
	a->first = true;
	fputc('[', f);
}

/* Call before writing each element */
static FILE *_arr_element(struct json_scope *a)
{
	_separate(a);
	return a->f;
}

static void _arr_end(struct json_scope *a)
{
	fputc(']', a->f);
}

static void _obj_string_list(struct json_scope *o, const char *name, struct oscap_string_iterator *it)
{
	struct json_scope arr;
	_arr_begin(&arr, _obj_member(o, name));
	while (oscap_string_iterator_has_more(it))
		_json_string(_arr_element(&arr), oscap_string_iterator_next(it));
	oscap_string_iterator_free(it);
	_arr_end(&arr);
}

static const char *_level_text(xccdf_level_t level)
{
	switch (level) {
		case XCCDF_UNKNOWN: return "unknown";
		case XCCDF_INFO: return "info";
		case XCCDF_LOW: return "low";
		case XCCDF_MEDIUM: return "medium";
		case XCCDF_HIGH: return "high";
		default: return NULL;
	}
}

static const char *_message_severity_text(xccdf_message_severity_t severity)
{
	switch (severity) {
		case XCCDF_MSG_INFO: return "info";
		case XCCDF_MSG_WARNING: return "warning";
		case XCCDF_MSG_ERROR: return "error";
		default: return NULL;
	}
}

static void _write_target_facts(struct json_scope *o, const struct xccdf_result *result)
{
	struct json_scope arr;
	_arr_begin(&arr, _obj_member(o, "target_facts"));
	struct xccdf_target_fact_iterator *it = xccdf_result_get_target_facts(result);
	while (xccdf_target_fact_iterator_has_more(it)) {
		struct xccdf_target_fact *fact = xccdf_target_fact_iterator_next(it);
		struct json_scope item;
		_obj_begin(&item, _arr_element(&arr));
		_obj_string(&item, "name", xccdf_target_fact_get_name(fact));
		_obj_string(&item, "value", xccdf_target_fact_get_value(fact));
		_obj_end(&item);
	}
	xccdf_target_fact_iterator_free(it);
	_arr_end(&arr);
}

static void _write_scores(struct json_scope *o, const struct xccdf_result *result)
{
	struct json_scope arr;
	_arr_begin(&arr, _obj_member(o, "scores"));
	struct xccdf_score_iterator *it = xccdf_result_get_scores(result);
	while (xccdf_score_iterator_has_more(it)) {
		struct xccdf_score *score = xccdf_score_iterator_next(it);
		struct json_scope item;
		_obj_begin(&item, _arr_element(&arr));
		_obj_string(&item, "system", xccdf_score_get_system(score));
		_obj_number(&item, "score", xccdf_score_get_score(score));
		_obj_number(&item, "maximum", xccdf_score_get_maximum(score));
		_obj_end(&item);
	}
	xccdf_score_iterator_free(it);
	_arr_end(&arr);
}

static void _write_result_record(FILE *f, struct xccdf_result *result, bool stig_viewer)
{
	struct xccdf_benchmark *benchmark = xccdf_result_get_benchmark(result);
	struct json_scope o;

	_obj_begin(&o, f);
	_obj_string(&o, "type", "result");
	_obj_int(&o, "format_version", JSON_FORMAT_VERSION);
	_obj_string(&o, "id", xccdf_result_get_id(result));
	if (stig_viewer)
		_obj_bool(&o, "stig_viewer_ids", true);
	_obj_string(&o, "benchmark_id", benchmark ? xccdf_benchmark_get_id(benchmark) : NULL);
	_obj_string(&o, "benchmark_href", xccdf_result_get_benchmark_uri(result));
	_obj_string(&o, "profile", xccdf_result_get_profile(result));
	_obj_string(&o, "start_time", xccdf_result_get_start_time(result));
	_obj_string(&o, "end_time", xccdf_result_get_end_time(result));
	_obj_string(&o, "test_system", xccdf_result_get_test_system(result));
	_obj_string_list(&o, "targets", xccdf_result_get_targets(result));
	_obj_string_list(&o, "target_addresses", xccdf_result_get_target_addresses(result));
	_write_target_facts(&o, result);
	_write_scores(&o, result);
	_obj_end(&o);
	fputc('\n', f);
}

static void _write_idents(struct json_scope *o, const struct xccdf_rule_result *rr)
{
	struct json_scope arr;
	_arr_begin(&arr, _obj_member(o, "idents"));
	struct xccdf_ident_iterator *it = xccdf_rule_result_get_idents(rr);
	while (xccdf_ident_iterator_has_more(it)) {
		struct xccdf_ident *ident = xccdf_ident_iterator_next(it);
		struct json_scope item;
		_obj_begin(&item, _arr_element(&arr));
		_obj_string(&item, "system", xccdf_ident_get_system(ident));
		_obj_string(&item, "id", xccdf_ident_get_id(ident));
		_obj_end(&item);
	}
	xccdf_ident_iterator_free(it);
	_arr_end(&arr);
}

static void _write_messages(struct json_scope *o, const struct xccdf_rule_result *rr)
{
	struct json_scope arr;
	_arr_begin(&arr, _obj_member(o, "messages"));
	struct xccdf_message_iterator *it = xccdf_rule_result_get_messages(rr);
	while (xccdf_message_iterator_has_more(it)) {
		struct xccdf_message *msg = xccdf_message_iterator_next(it);
		struct json_scope item;
		_obj_begin(&item, _arr_element(&arr));
		_obj_string(&item, "severity", _message_severity_text(xccdf_message_get_severity(msg)));
		_obj_string(&item, "content", xccdf_message_get_content(msg));
		_obj_end(&item);
	}
	xccdf_message_iterator_free(it);
	_arr_end(&arr);
}

/*
 * The scan-level fields identifying where a rule result comes from are repeated
 * on every record, so a record can be ingested on its own, even when the output
 * of many scans ends up in one index.
 * stig_rule_id is NULL unless the rule is reported under its DISA STIG rule id.
 */
static void _write_rule_result(FILE *f, struct xccdf_result *result, struct xccdf_rule_result *rr, const char *stig_rule_id)
{
	struct xccdf_benchmark *benchmark = xccdf_result_get_benchmark(result);
	struct json_scope o;

	_obj_begin(&o, f);
	_obj_string(&o, "type", "rule_result");
	_obj_string(&o, "result_id", xccdf_result_get_id(result));
	_obj_string(&o, "profile", xccdf_result_get_profile(result));
	_obj_string(&o, "benchmark_id", benchmark ? xccdf_benchmark_get_id(benchmark) : NULL);
	_obj_string(&o, "start_time", xccdf_result_get_start_time(result));
	_obj_string_list(&o, "targets", xccdf_result_get_targets(result));
	if (stig_rule_id != NULL) {
		_obj_string(&o, "idref", stig_rule_id);
		_obj_string(&o, "xccdf_idref", xccdf_rule_result_get_idref(rr));
	} else {
		_obj_string(&o, "idref", xccdf_rule_result_get_idref(rr));
	}
	_obj_string(&o, "result", xccdf_test_result_type_get_text(xccdf_rule_result_get_result(rr)));
	_obj_string(&o, "severity", _level_text(xccdf_rule_result_get_severity(rr)));
	_obj_number(&o, "weight", xccdf_rule_result_get_weight(rr));
	_obj_string(&o, "time", xccdf_rule_result_get_time(rr));
	_write_idents(&o, rr);
	_write_messages(&o, rr);
	_obj_end(&o);
	fputc('\n', f);
}

/* Like the XML exports, "-" is the standard output */
static FILE *_open_output(const char *filepath)
{
	if (strcmp(filepath, "-") == 0)
		return stdout;

	int fd = oscap_open_writable(filepath);	/* sets the error on failure */
	if (fd == -1)
		return NULL;
	FILE *f = fdopen(fd, "w");
	if (f == NULL) {
		oscap_seterr(OSCAP_EFAMILY_GLIBC, "Could not open '%s' for writing: %s", filepath, strerror(errno));
		close(fd);
	}
	return f;
}

/* A partial output is removed on failure, but never a device or pipe such as /dev/stdout */
static bool _is_regular_file(FILE *f)
{
#ifdef S_ISREG
	struct stat st;
	return fstat(fileno(f), &st) == 0 && S_ISREG(st.st_mode);
#else
	return true;
#endif
}

struct stig_ctx {
	FILE *f;
	struct xccdf_result *result;
};

static void _stig_rule_result_cb(struct xccdf_rule_result *rr, const char *stig_rule_id, void *user_data)
{
	struct stig_ctx *ctx = user_data;
	_write_rule_result(ctx->f, ctx->result, rr, stig_rule_id);
}

static int _export_json(struct xccdf_result *result, const char *filepath, bool stig_viewer)
{
	if (stig_viewer && xccdf_result_get_benchmark(result) == NULL) {
		oscap_seterr(OSCAP_EFAMILY_XCCDF, "Cannot export STIG rule ids: the TestResult is not attached to a benchmark.");
		return -1;
	}

	FILE *f = _open_output(filepath);
	if (f == NULL)
		return -1;
	bool regular = _is_regular_file(f);

	_write_result_record(f, result, stig_viewer);

	if (stig_viewer) {
		struct stig_ctx ctx = { f, result };
		xccdf_result_foreach_stig_rule_result(result, xccdf_result_get_benchmark(result), _stig_rule_result_cb, &ctx);
	} else {
		struct xccdf_rule_result_iterator *rrs = xccdf_result_get_rule_results(result);
		while (xccdf_rule_result_iterator_has_more(rrs))
			_write_rule_result(f, result, xccdf_rule_result_iterator_next(rrs), NULL);
		xccdf_rule_result_iterator_free(rrs);
	}

	bool failed = ferror(f) != 0;
	if (f == stdout) {
		if (fflush(f) != 0)
			failed = true;
	} else if (fclose(f) != 0) {
		failed = true;
	}
	if (failed) {
		oscap_seterr(OSCAP_EFAMILY_GLIBC, "Could not write '%s': %s", filepath, strerror(errno));
		if (regular)
			remove(filepath);
		return -1;
	}
	return 0;
}

int xccdf_result_export_json(struct xccdf_result *result, const char *filepath)
{
	return _export_json(result, filepath, false);
}

int xccdf_result_export_stig_viewer_json(struct xccdf_result *result, const char *filepath)
{
	return _export_json(result, filepath, true);
}
