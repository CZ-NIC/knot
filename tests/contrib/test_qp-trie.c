/*  Copyright (C) CZ.NIC, z.s.p.o. and contributors
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  For more information, see <https://www.knot-dns.cz/>
 */

#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <tap/basic.h>

#include "contrib/qp-trie/trie.h"
#include "contrib/macros.h"
#include "contrib/string.h"
#include "libknot/dname.h"
#include "libknot/errcode.h"

/* UCW array sorting defines. */
#define ASORT_PREFIX(X) str_key_##X
#define ASORT_KEY_TYPE char*
#define ASORT_LT(x, y) (strcmp((x), (y)) < 0)
#include "contrib/ucw/array-sort.h"

/* Constants. */
#define KEY_MAXLEN 64

/* Generate random key. */
static const char *alphabet = "abcdefghijklmn0123456789";
static char *str_key_rand(size_t len)
{
	char *s = calloc(len, sizeof(*s));
	for (unsigned i = 0; i < len - 1; ++i) {
		s[i] = alphabet[rand() % strlen(alphabet)];
	}
	return s;
}

/* Check lesser or equal result. */
static bool str_key_get_leq(trie_t *trie, char **keys, size_t i, size_t size)
{
	static char key_buf[KEY_MAXLEN];

	int ret = 0;
	trie_val_t *val = NULL;
	const char *key = keys[i];
	size_t key_len = strlen(key) + 1;
	memcpy(key_buf, key, key_len);

	/* Count equal first keys. */
	size_t first_key_count = 1;
	for (size_t k = 1; k < size; ++k) {
		if (strcmp(keys[0], keys[k]) == 0) {
			first_key_count += 1;
		} else {
			break;
		}
	}

	/* Before current key. */
	key_buf[key_len - 2] -= 1;
	if (i < first_key_count) {
		ret = trie_get_leq(trie, (uint8_t *)key_buf, key_len, &val);
		if (ret != KNOT_ENOENT) {
			diag("%s: leq for key BEFORE %zu/'%s' ret = %d", __func__, i, keys[i], ret);
			return false; /* No key before first. */
		}
	} else {
		ret = trie_get_leq(trie, (uint8_t *)key_buf, key_len, &val);
		if (ret < KNOT_EOK || strcmp(*val, key_buf) > 0) {
			diag("%s: '%s' is not before the key %zu/'%s'", __func__, (char*)*val, i, keys[i]);
			return false; /* Found key must be LEQ than searched. */
		}
	}

	/* Current key. */
	key_buf[key_len - 2] += 1;
	ret = trie_get_leq(trie, (uint8_t *)key_buf, key_len, &val);
	if (! (ret == KNOT_EOK && val && strcmp(*val, key_buf) == 0)) {
		diag("%s: leq for key %zu/'%s' ret = %d", __func__, i, keys[i], ret);
		return false; /* Must find equal match. */
	}

	/* After the current key. */
	key_buf[key_len - 2] += 1;
	ret = trie_get_leq(trie, (uint8_t *)key_buf, key_len, &val);
	if (! (ret >= KNOT_EOK && strcmp(*val, key_buf) <= 0)) {
		diag("%s: leq for key AFTER %zu/'%s' ret = %d %s", __func__, i, keys[i], ret, (char*)*val);
		return false; /* Every key must have its LEQ match. */
	}

	return true;

}

static void test_wildcards(void)
{
	/* Test zone. */
	const char *names[] = {
		"*",
		"example.cz",
		"*.example.cz",
		"+.example.cz",

		"*.exampld.cz",
		"www.exampld.cz",
	};
	/* Query-answer pairs for wildcard search. */
	const char *qa_pairs[][2] = {
		{ ".", NULL },
		{ "*", "*" },
		{ "bar", "*" },
		{ "foo.test.", "*" },
		{ "example.cz", "example.cz" },
		{ "*.example.cz", "*.example.cz" },
		{ "a.example.cz", "*.example.cz" },
		{ "ab.cd.example.cz", "*.example.cz" },
		{ "a+.example.cz", "*.example.cz" },
		{ "+.example.cz", "+.example.cz" },
		{ "exampld.cz", NULL },
		{ ":.exampld.cz", "*.exampld.cz" },
		{ "ww.exampld.cz", "*.exampld.cz" },
	};

	trie_t *trie = trie_create(NULL);
	if (!trie) ok(false, "trie: create");

	/* Insert the whole zone. */
	for (int i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
		knot_dname_storage_t dname_st, lf_st;
		const knot_dname_t
			*dname = knot_dname_from_str(dname_st, names[i], sizeof(dname_st)),
			*lf = knot_dname_lf(dname, lf_st);
		if (!dname || !lf) {
			ok(false, "trie: converting '%s'", names[i]);
			return;
		}

		trie_val_t *val = trie_get_ins(trie, lf + 1 , lf[0]);
		if (!val || *val != NULL) {
			ok(false, "trie: inserting '%s' (as dname_lf)", names[i]);
			return;
		}
		*val = (void *)names[i];
	}

	/* Perform each test query. */
	for (int i = 0; i < sizeof(qa_pairs) / sizeof(qa_pairs[0]); ++i) {
		knot_dname_storage_t q_dname_st, q_lf_st;
		const knot_dname_t *q_dname =
			knot_dname_from_str(q_dname_st, qa_pairs[i][0], sizeof(q_dname_st));
		const knot_dname_t *q_lf = knot_dname_lf(q_dname, q_lf_st);
		if (!q_dname || !q_lf) {
			ok(false, "trie: converting '%s'", qa_pairs[i][0]);
			return;
		}

		const char **ans = (const char **)trie_get_try_wildcard(trie, q_lf + 1, q_lf[0]);
		bool is_ok = !!ans == !!qa_pairs[i][1] && (!ans || !strcmp(*ans, qa_pairs[i][1]));
		if (!is_ok) {
			ok(false, "trie: wildcard test for '%s' -> '%s'",
				qa_pairs[i][0], ans ? *ans : "<null>");
			return;
		}
	}

	trie_free(trie);
	ok(true, "trie: wildcard searches");
}

static void test_next_nosuffix(void)
{
	/* Sorted keys, inserted without the terminating zero, so they prefix each other. */
	static const char *all[] = { "", "a", "ab", "abc", "abd", "ac", "b", "ba", "c", "ca", "cab" };
	const size_t all_count = sizeof(all) / sizeof(all[0]);

	/* Try with and without the empty key, which prefixes everything. */
	for (size_t first = 0; first < 2; ++first) {
		trie_t *trie = trie_create(NULL);
		if (!trie) bail("trie_create");
		for (size_t i = first; i < all_count; ++i) {
			trie_val_t *val = trie_get_ins(trie, (const uint8_t *)all[i], strlen(all[i]));
			if (!val) bail("trie_get_ins");
			*val = (void *)all[i];
		}

		bool passed = true;
		for (size_t i = first; i < all_count; ++i) {
			size_t next = i + 1;
			while (next < all_count && strncmp(all[next], all[i], strlen(all[i])) == 0) {
				++next;
			}
			const char *expected = next < all_count ? all[next] : NULL;

			trie_it_t *it = trie_it_begin(trie);
			if (!it) bail("trie_it_begin");
			int ret = trie_it_get_leq(it, (const uint8_t *)all[i], strlen(all[i]));
			if (ret != KNOT_EOK) bail("trie_it_get_leq");
			trie_it_next_nosuffix(it);
			const char *got = trie_it_finished(it) ? NULL : *trie_it_val(it);
			if (got != expected) {
				diag("trie: nosuffix next of '%s' is '%s', expected '%s'", all[i],
				     got ? got : "<end>", expected ? expected : "<end>");
				passed = false;
			}
			trie_it_free(it);
		}
		ok(passed, "trie: next without subtree, %s empty key", first == 0 ? "with" : "without");
		trie_free(trie);
	}
}

int main(int argc, char *argv[])
{
	plan_lazy();

	/* Random keys. */
	srand(time(NULL));
	unsigned key_count = 100000;
	char **keys = malloc(sizeof(char*) * key_count);
	/* key must have at least one char and a nul terminator
	   so that the before/after checks have a char to modify */
	for (unsigned i = 0; i < key_count; ++i) {
		keys[i] = str_key_rand(rand() % (KEY_MAXLEN - 2) + 2);
	}

	/* Sort random keys. */
	str_key_sort(keys, key_count);

	/* Create trie */
	trie_val_t *val = NULL;
	trie_t *trie = trie_create(NULL);
	ok(trie != NULL, "trie: create");

	/* Insert keys */
	bool passed = true;
	size_t inserted = 0;
	for (unsigned i = 0; i < key_count; ++i) {
		val = trie_get_ins(trie, (uint8_t *)keys[i], strlen(keys[i]) + 1);
		if (!val) {
			passed = false;
			break;
		}
		if (*val == NULL) {
			*val = keys[i];
			++inserted;
		}
	}
	ok(passed, "trie: insert");

	/* Check total insertions against trie weight. */
	is_int(trie_weight(trie), inserted, "trie: trie weight matches insertions");

	/* Lookup all keys */
	passed = true;
	for (unsigned i = 0; i < key_count; ++i) {
		val = trie_get_try(trie, (uint8_t *)keys[i], strlen(keys[i]) + 1);
		if (val && (*val == keys[i] || strcmp(*val, keys[i]) == 0)) {
			continue;
		} else {
			diag("trie: mismatch on element '%u'", i);
			passed = false;
			break;
		}
	}
	ok(passed, "trie: lookup all keys");

	/* Lesser or equal lookup. */
	passed = true;
	for (unsigned i = 0; i < key_count; ++i) {
		if (!str_key_get_leq(trie, keys, i, key_count)) {
			passed = false;
			for (int off = -10; off < 10; ++off) {
				int k = (int)i + off;
				if (k < 0 || k >= key_count) {
					continue;
				}
				diag("[%u/%d]: %s%s", i, off, off == 0?">":"",keys[k]);
			}
			break;
		}
	}
	ok(passed, "trie: find lesser or equal for all keys");

	/* Sorted iteration. */
	char key_buf[KEY_MAXLEN] = {'\0'};
	size_t iterated = 0;
	trie_it_t *it = trie_it_begin(trie);
	while (!trie_it_finished(it)) {
		size_t cur_key_len = 0;
		const char *cur_key = (const char *)trie_it_key(it, &cur_key_len);
		if (iterated > 0) { /* Only if previous exists. */
			if (strcmp(key_buf, cur_key) > 0) {
				diag("'%s' <= '%s' FAIL\n", key_buf, cur_key);
				break;
			}
		}
		++iterated;
		memcpy(key_buf, cur_key, cur_key_len);
		trie_it_next(it);
	}
	is_int(inserted, iterated, "trie: sorted iteration");
	trie_it_free(it);

	/* Errors of removing the first item; nothing may get removed. */
	uint8_t first_buf[KEY_MAXLEN];
	const uint8_t *first_key = NULL;
	uint32_t first_len = 0;
	val = trie_get_first(trie, &first_key, &first_len);
	ok(val != NULL && strcmp(*val, keys[0]) == 0 && first_len == strlen(keys[0]) + 1 &&
	   memcmp(first_key, keys[0], first_len) == 0, "trie: get first");
	uint32_t len = first_len - 1;
	is_int(KNOT_ENOBUFS, trie_del_first(trie, first_buf, &len, NULL), "trie: del first, short buffer");
	is_int(first_len, len, "trie: del first, needed buffer size");
	is_int(KNOT_EINVAL, trie_del_first(trie, first_buf, NULL, NULL), "trie: del first, missing length");
	is_int(inserted, trie_weight(trie), "trie: del first, nothing removed on error");

	/* Drain the trie from the first item. */
	passed = true;
	size_t removed = 0;
	for (unsigned i = 0; i < key_count; ++i) {
		if (i > 0 && strcmp(keys[i - 1], keys[i]) == 0) {
			continue; /* Duplicate keys were inserted just once. */
		}
		trie_val_t del_val = NULL;
		len = sizeof(first_buf);
		int ret = trie_del_first(trie, first_buf, &len, &del_val);
		if (ret != KNOT_EOK || len != strlen(keys[i]) + 1 ||
		    memcmp(first_buf, keys[i], len) != 0 || del_val != keys[i] ||
		    trie_weight(trie) != inserted - ++removed) {
			diag("trie: del first mismatch on element '%u', ret = %d", i, ret);
			passed = false;
			break;
		}
	}
	ok(passed, "trie: drain by deleting first");
	is_int(0, trie_weight(trie), "trie: empty after drain");
	ok(trie_get_first(trie, NULL, NULL) == NULL, "trie: get first, empty trie");
	is_int(KNOT_ENOENT, trie_del_first(trie, NULL, NULL, NULL), "trie: del first, empty trie");

	/* Cleanup */
	for (unsigned i = 0; i < key_count; ++i) {
		free(keys[i]);
	}
	free(keys);
	trie_free(trie);

	/* Test trie_get_try_wildcard(). */
	test_wildcards();

	/* Test trie_it_next_nosuffix(). */
	test_next_nosuffix();

	return 0;
}
