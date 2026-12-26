/* openkeri: KERI, ACDC and CESR for C, and for each language that calls C.
 *
 * One function takes the name of an operation and its arguments as JSON, and
 * answers in JSON: {"ok":true,...} or {"ok":false,"error":"..."}. The
 * operations are listed at https://docs.rs/openkeri/latest/openkeri/api/, and
 * those of did:webs and the Trust Spanning Protocol at
 * https://docs.rs/openkeri-json.
 *
 *     const char *answer = openkeri_call("salt.new", "{}");
 *     ...
 *     openkeri_free(answer);
 */
#ifndef OPENKERI_H
#define OPENKERI_H

#ifdef __cplusplus
extern "C" {
#endif

/* Runs one operation. Both arguments are UTF-8 text that ends with a NUL. They
 * are read during the call and not kept. An operation with no arguments takes
 * "{}".
 *
 * The answer is UTF-8 text that ends with a NUL. It is never NULL: a refusal, a
 * NULL argument and text that is not UTF-8 are each an answer with "ok":false.
 * Do not change it. Give it to openkeri_free once, and not to free().
 *
 * Any thread may call, several at a time. A party that "party.open" makes
 * belongs to the thread that opened it: another thread is told that there is
 * no such party, and the party ends with its thread. A language that moves its
 * work between threads (Go, Kotlin, Swift) gives a party a thread of its own.
 *
 * An answer may hold a secret, such as a seed. openkeri_free wipes it. The
 * arguments are the caller's to wipe. */
const char *openkeri_call(const char *operation, const char *arguments);

/* Wipes an answer of openkeri_call and frees it, on any thread. NULL is
 * allowed, and does nothing. */
void openkeri_free(const char *answer);

/* The version of this library, such as "0.1.1". It is not freed. */
const char *openkeri_version(void);

#ifdef __cplusplus
}
#endif

#endif
