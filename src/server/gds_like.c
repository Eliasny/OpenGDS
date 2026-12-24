/* OpenGDS - the LIKE pattern of the Query filters (OPC 10000-12 §6.5.10,
 * §6.5.11: "the syntax used by the LIKE FilterOperator described in OPC
 * 10000-4"; OPC 10000-4 §7.7.3 Table 120):
 *   %      any string of zero or more characters
 *   _      any one character
 *   \x     the character x, also in a list
 *   [ab]   one character of the list; a-z in a list is a range
 *   [^ab]  one character that is not in the list
 * Characters are code points of the UTF-8 text, compared case sensitive.
 * What Table 120 leaves open is taken so: "^" is special only as the first
 * character of a list; "-" is literal at the start or end of a list; a
 * reversed range matches nothing; the first "]" without "\" ends the list;
 * a pattern with a list that does not end, or with "\" as its last
 * character, matches nothing.
 * SPDX-License-Identifier: MPL-2.0 */
#include <stdint.h>

#include "gds_internal.h"
#include "common/banned.h"

/* The code point at s[0..n), n > 0, and its length. A byte that starts no
 * UTF-8 sequence is one character of its own, equal to no code point. */
static size_t utf8_next(const UA_Byte *s, size_t n, UA_UInt32 *cp) {
    static const UA_UInt32 least[] = {0, 0, 0x80, 0x800, 0x10000};
    UA_Byte b = s[0];
    size_t len = b < 0x80 ? 1 : (b & 0xe0) == 0xc0 ? 2 : (b & 0xf0) == 0xe0 ? 3
                 : (b & 0xf8) == 0xf0 ? 4 : 0;
    UA_UInt32 c = len == 1 ? b : len ? b & (0x7fu >> len) : 0;
    bool ok = len > 0 && len <= n;
    for(size_t i = 1; ok && i < len; i++) {
        ok = (s[i] & 0xc0) == 0x80;
        c = (c << 6) | (s[i] & 0x3fu);
    }
    if(!ok || c < least[len] || c > 0x10ffff || (c >= 0xd800 && c <= 0xdfff)) {
        *cp = 0x110000u + b;
        return 1;
    }
    *cp = c;
    return len;
}

/* A character in a list, "\" taking the next one as it is. 0: the pattern
 * ends first. */
static size_t list_char(const UA_Byte *p, size_t n, UA_UInt32 *cp) {
    size_t esc = p[0] == '\\' ? 1 : 0;
    return esc < n ? esc + utf8_next(p + esc, n - esc, cp) : 0;
}

/* The list at p[0] == '[': is c one it matches? Returns its length, 0 if it
 * does not end. */
static size_t list(const UA_Byte *p, size_t n, UA_UInt32 c, bool *hit) {
    size_t i = 1;
    bool negated = i < n && p[i] == '^', found = false;
    if(negated)
        i++;
    bool first = true;
    while(i < n && p[i] != ']') {
        bool dash = p[i] == '-';
        UA_UInt32 lo = 0;
        size_t k = list_char(p + i, n - i, &lo);
        if(k == 0)
            return 0;
        i += k;
        UA_UInt32 hi = lo;
        /* "x-y", unless a "-" is at an end of the list */
        if(!(first && dash) && i + 1 < n && p[i] == '-' && p[i + 1] != ']' && p[i + 1] != '-') {
            k = list_char(p + i + 1, n - i - 1, &hi);
            if(k == 0)
                return 0;
            i += 1 + k;
        }
        found = found || (c >= lo && c <= hi);
        first = false;
    }
    if(i >= n)
        return 0;
    *hit = found != negated;
    return i + 1;
}

/* One element of the pattern at p[0..n), which is not '%': does it match c?
 * Returns its length, 0 if it is unfinished. */
static size_t element(const UA_Byte *p, size_t n, UA_UInt32 c, bool *hit) {
    if(p[0] == '[')
        return list(p, n, c, hit);
    if(p[0] == '_') {
        *hit = true;
        return 1;
    }
    UA_UInt32 want = 0;
    size_t k = list_char(p, n, &want);
    *hit = k > 0 && c == want;
    return k;
}

/* Greedy with one backtrack point: O(pattern * text), no recursion. An
 * unfinished element matches nothing and is never passed, so neither is its
 * pattern. */
bool gds_like(const UA_String *pattern, const UA_String *text) {
    const UA_Byte *p = pattern->data, *t = text->data;
    size_t pn = pattern->length, tn = text->length;
    size_t pi = 0, ti = 0, star = SIZE_MAX, mark = 0;
    while(ti < tn) {
        UA_UInt32 c = 0;
        size_t cl = utf8_next(t + ti, tn - ti, &c);
        if(pi < pn && p[pi] == '%') {
            star = pi++;
            mark = ti;
            continue;
        }
        bool hit = false;
        size_t k = pi < pn ? element(p + pi, pn - pi, c, &hit) : 0;
        if(hit) {
            pi += k;
            ti += cl;
        } else if(star != SIZE_MAX) {
            /* the '%' takes one character more */
            pi = star + 1;
            mark += utf8_next(t + mark, tn - mark, &c);
            ti = mark;
        } else {
            return false;
        }
    }
    while(pi < pn && p[pi] == '%')
        pi++;
    return pi == pn;
}
