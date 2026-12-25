/* The interface as a C program uses it: an identifier made, its inception
 * signed, and the log verified as a party with no keys verifies one. The
 * check.sh beside this file builds and runs it, against the shared library and
 * the static one, as C and as C++.
 *
 * It takes values out of an answer as the JSON they are written in, quotes and
 * escapes and all, and puts them into the next arguments. A program of your
 * own would use a JSON library. */
#include "openkeri.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(holds)                                                       \
    do {                                                                   \
        if (!(holds)) {                                                    \
            fprintf(stderr, "line %d: %s does not hold\n", __LINE__, #holds); \
            exit(1);                                                       \
        }                                                                  \
    } while (0)

/* Runs an operation that must succeed. */
static const char *call(const char *operation, const char *arguments) {
    const char *answer = openkeri_call(operation, arguments);
    CHECK(answer != NULL);
    if (strstr(answer, "\"ok\":true") == NULL) {
        fprintf(stderr, "%s: %s\n", operation, answer);
        exit(1);
    }
    return answer;
}

/* Copies the text value of a name, with its quotes, into `to`. */
static void value(const char *answer, const char *name, char *to, size_t size) {
    char quoted[64];
    const char *from, *end;
    size_t length;
    snprintf(quoted, sizeof quoted, "\"%s\":\"", name);
    from = strstr(answer, quoted);
    CHECK(from != NULL);
    from += strlen(quoted) - 1;
    for (end = from + 1; *end != '"'; end++) {
        CHECK(*end != '\0');
        if (*end == '\\') {
            end++;
        }
    }
    length = (size_t)(end - from) + 1;
    CHECK(length < size);
    memcpy(to, from, length);
    to[length] = '\0';
}

static int refuses(const char *operation, const char *arguments, const char *why) {
    const char *answer = openkeri_call(operation, arguments);
    int refused;
    CHECK(answer != NULL);
    refused = strstr(answer, "\"ok\":false") != NULL && strstr(answer, why) != NULL;
    openkeri_free(answer);
    return refused;
}

int main(void) {
    char arguments[8192], salt[64], seed[64], key[64], next[64], pre[64];
    char event[2048], signature[128], message[4096];
    const char *answer;

    printf("openkeri-c %s\n", openkeri_version());

    /* Keys from a new salt: a signing key, and the digest of the next one. */
    answer = call("salt.new", "{}");
    value(answer, "salt", salt, sizeof salt);
    openkeri_free(answer);
    snprintf(arguments, sizeof arguments, "{\"salt\":%s,\"tier\":\"test\"}", salt);
    answer = call("keep.key", arguments);
    value(answer, "seed", seed, sizeof seed);
    value(answer, "key", key, sizeof key);
    openkeri_free(answer);
    snprintf(arguments, sizeof arguments, "{\"salt\":%s,\"tier\":\"test\",\"ridx\":1}", salt);
    answer = call("keep.key", arguments);
    value(answer, "seed", next, sizeof next);
    openkeri_free(answer);
    snprintf(arguments, sizeof arguments, "{\"seed\":%s}", next);
    answer = call("key", arguments);
    value(answer, "digest", next, sizeof next);
    openkeri_free(answer);

    /* The inception, signed. */
    snprintf(arguments, sizeof arguments, "{\"keys\":[%s],\"next\":[%s]}", key, next);
    answer = call("incept", arguments);
    value(answer, "event", event, sizeof event);
    value(answer, "pre", pre, sizeof pre);
    openkeri_free(answer);
    snprintf(arguments, sizeof arguments, "{\"seed\":%s,\"text\":%s,\"index\":0}", seed, event);
    answer = call("sign", arguments);
    value(answer, "signature", signature, sizeof signature);
    openkeri_free(answer);
    snprintf(arguments, sizeof arguments, "{\"event\":%s,\"signatures\":[%s]}", event, signature);
    answer = call("message", arguments);
    value(answer, "message", message, sizeof message);
    openkeri_free(answer);

    /* A party with no keys takes the log and holds the identifier. */
    snprintf(arguments, sizeof arguments,
             "{\"messages\":%s,\"registry_events\":[],\"credentials\":[]}", message);
    answer = call("verify", arguments);
    CHECK(strstr(answer, pre) != NULL);
    CHECK(strstr(answer, "\"refused\":[]") != NULL);
    openkeri_free(answer);

    /* What is wrong is an answer too, and never NULL. */
    CHECK(refuses(NULL, "{}", "the operation: a null pointer"));
    CHECK(refuses("salt.new", NULL, "the arguments: a null pointer"));
    CHECK(refuses("salt.new", "{\"a\":\"\xff\"}", "the arguments: not UTF-8"));
    CHECK(refuses("no-such-operation", "{}", "error"));
    CHECK(refuses("salt.new", "not JSON", "error"));
    openkeri_free(NULL);

    puts("the interface holds");
    return 0;
}
