/* Native C ABI test for libdeadbolt (pkg/db_ffi): drives a full device, vault,
 * item, TOTP, generator, repack and zero-KDF viewer round trip through dbf_mobile_call.
 * Usage: abi_test <scratch-dir>   (exit 0 on success) */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "deadbolt.h"

static int failures = 0;

static char *call(const char *req) {
    uint64_t h = dbf_mobile_call((const uint8_t *)req, strlen(req));
    if (h == 0) {
        fprintf(stderr, "dbf_mobile_call trapped (%d): %s\n", dbf_rt_last_trap_code(), dbf_rt_last_trap_msg());
        exit(2);
    }
    uint64_t n = dbf_response_len(h);
    char *out = malloc(n + 1);
    if (n > 0 && dbf_response_take(h, (uint8_t *)out, 0) != -2) { fprintf(stderr, "expected -2 for short buffer\n"); exit(2); }
    int64_t got = dbf_response_take(h, (uint8_t *)out, n);
    if (got != (int64_t)n) { fprintf(stderr, "take returned %lld for %llu\n", (long long)got, (unsigned long long)n); exit(2); }
    out[n] = 0;
    if (dbf_response_take(h, (uint8_t *)out, n) != -1) { fprintf(stderr, "handle not freed\n"); exit(2); }
    return out;
}

static void expect(const char *what, const char *resp, const char *needle) {
    if (!strstr(resp, needle)) {
        fprintf(stderr, "FAIL %s: missing %s in %s\n", what, needle, resp);
        failures++;
    } else {
        printf("ok   %s\n", what);
    }
}

/* Copies the JSON string value after "key":" into buf. */
static void field(const char *resp, const char *key, char *buf, size_t cap) {
    char pat[64];
    snprintf(pat, sizeof pat, "\"%s\":\"", key);
    const char *p = strstr(resp, pat);
    if (!p) { fprintf(stderr, "no %s in %s\n", key, resp); exit(2); }
    p += strlen(pat);
    size_t i = 0;
    while (p[i] && p[i] != '"' && i + 1 < cap) { buf[i] = p[i]; i++; }
    buf[i] = 0;
}

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: abi_test <dir>\n"); return 2; }
    char priv[1024], shared[1024], req[8192], sess[64], vault[128], item[64], bundle[512], viewer[64], vdir[2048], key[128];
    snprintf(priv, sizeof priv, "%s/private", argv[1]);
    snprintf(shared, sizeof shared, "%s/shared", argv[1]);
    char *r;

    if (dbf_mobile_version() != 0x00010000u) { fprintf(stderr, "bad version\n"); return 1; }
    r = call("{\"op\":\"version\"}"); expect("version", r, "\"ok\":true"); free(r);
    r = call("not json"); expect("bad json", r, "\"invalid_input\""); free(r);
    r = call("{\"op\":\"gen_password\",\"length\":24}"); expect("gen_password", r, "\"ok\":true"); free(r);
    r = call("{\"op\":\"gen_password\",\"words\":5,\"separator\":\"-\"}"); expect("gen_passphrase", r, "-"); free(r);
    r = call("{\"op\":\"totp\",\"uri\":\"otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ\",\"now_ms\":59000}");
    expect("totp rfc6238", r, "\"code\":\"287082\""); free(r);
    r = call("{\"op\":\"schemas\"}"); expect("schemas", r, "\"kind\":\"login\""); free(r);
    r = call("{\"op\":\"passphrase_check\",\"passphrase\":\"short\"}"); expect("passphrase_check", r, "\"valid\":false"); free(r);

    snprintf(req, sizeof req, "{\"op\":\"device_initialized\",\"private_dir\":\"%s\"}", priv);
    r = call(req); expect("not initialized", r, "\"result\":false"); free(r);
    snprintf(req, sizeof req, "{\"op\":\"device_setup\",\"private_dir\":\"%s\",\"shared_dir\":\"%s\",\"passphrase\":\"correct horse battery\",\"device_name\":\"Test iPhone\",\"fast_kdf\":true}", priv, shared);
    r = call(req); expect("device_setup", r, "\"session\""); field(r, "session", sess, sizeof sess); free(r);

    snprintf(req, sizeof req, "{\"op\":\"vault_create\",\"session\":\"%s\",\"name\":\"personal\"}", sess);
    r = call(req); expect("vault_create", r, "\"recovery_words\""); field(r, "id", vault, sizeof vault); free(r);

    snprintf(req, sizeof req, "{\"op\":\"item_create\",\"session\":\"%s\",\"vault\":\"%s\",\"kind\":\"login\",\"title\":\"Example\","
        "\"fields\":[{\"name\":\"username\",\"value\":\"alice\"},{\"name\":\"password\",\"value\":\"hunter2-hunter2\"},"
        "{\"name\":\"url\",\"value\":\"https://login.example.com/x\"},{\"name\":\"otp\",\"value\":\"otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ\"}]}", sess, vault);
    r = call(req); expect("item_create", r, "\"id\""); field(r, "id", item, sizeof item); free(r);

    snprintf(req, sizeof req, "{\"op\":\"items\",\"session\":\"%s\",\"vault\":\"%s\"}", sess, vault);
    r = call(req); expect("items", r, "\"label\":\"Example\""); expect("items has_totp", r, "\"has_totp\":true"); free(r);
    snprintf(req, sizeof req, "{\"op\":\"item_get\",\"session\":\"%s\",\"vault\":\"%s\",\"id\":\"%s\"}", sess, vault, item);
    r = call(req); expect("item_get", r, "hunter2-hunter2"); free(r);
    snprintf(req, sizeof req, "{\"op\":\"item_update\",\"session\":\"%s\",\"vault\":\"%s\",\"id\":\"%s\",\"set_fields\":[{\"name\":\"password\",\"value\":\"rotated-pass-1\"}],\"favorite\":true}", sess, vault, item);
    r = call(req); expect("item_update", r, "\"ok\":true"); free(r);
    snprintf(req, sizeof req, "{\"op\":\"item_get\",\"session\":\"%s\",\"vault\":\"%s\",\"id\":\"%s\"}", sess, vault, item);
    r = call(req); expect("item_get updated", r, "rotated-pass-1"); expect("item favorite", r, "\"favorite\":true"); free(r);
    snprintf(req, sizeof req, "{\"op\":\"item_totp\",\"session\":\"%s\",\"vault\":\"%s\",\"id\":\"%s\",\"now_ms\":59000}", sess, vault, item);
    r = call(req); expect("item_totp", r, "287082"); free(r);
    snprintf(req, sizeof req, "{\"op\":\"devices\",\"session\":\"%s\",\"vault\":\"%s\"}", sess, vault);
    r = call(req); expect("devices", r, "\"is_this_device\":true"); free(r);
    snprintf(req, sizeof req, "{\"op\":\"identities\",\"session\":\"%s\"}", sess);
    r = call(req); expect("identities", r, "\"example.com\""); free(r);

    snprintf(req, sizeof req, "{\"op\":\"repack\",\"session\":\"%s\",\"vault\":\"%s\"}", sess, vault);
    r = call(req); expect("repack", r, "\"item_count\":1"); field(r, "bundle", bundle, sizeof bundle); field(r, "vault_dir", vdir, sizeof vdir); free(r);

    snprintf(req, sizeof req, "{\"op\":\"biometric_enroll\",\"session\":\"%s\"}", sess);
    r = call(req); expect("biometric_enroll", r, "wrapping_key"); field(r, "wrapping_key", key, sizeof key); free(r);
    snprintf(req, sizeof req, "{\"op\":\"lock\",\"session\":\"%s\"}", sess);
    r = call(req); free(r);
    snprintf(req, sizeof req, "{\"op\":\"vaults\",\"session\":\"%s\"}", sess);
    r = call(req); expect("locked after lock", r, "\"locked\""); free(r);

    /* Zero-KDF viewer from the bundle alone. */
    snprintf(req, sizeof req, "{\"op\":\"bundle_usable\",\"bundle\":\"%s\"}", bundle);
    r = call(req); expect("bundle_usable", r, "\"result\":true"); free(r);
    snprintf(req, sizeof req, "{\"op\":\"viewer_open\",\"bundle\":\"%s\",\"vault_dir\":\"%s\"}", bundle, vdir);
    r = call(req); expect("viewer_open", r, "\"viewer\""); field(r, "viewer", viewer, sizeof viewer); free(r);
    snprintf(req, sizeof req, "{\"op\":\"viewer_lookup\",\"viewer\":\"%s\",\"query\":\"https://example.com/login\"}", viewer);
    r = call(req); expect("viewer_lookup", r, item); free(r);
    snprintf(req, sizeof req, "{\"op\":\"viewer_lookup\",\"viewer\":\"%s\",\"query\":\"https://other.org\"}", viewer);
    r = call(req); expect("viewer_lookup miss", r, "\"result\":[]"); free(r);
    snprintf(req, sizeof req, "{\"op\":\"viewer_fill\",\"viewer\":\"%s\",\"id\":\"%s\",\"now_ms\":59000}", viewer, item);
    r = call(req); expect("viewer_fill", r, "rotated-pass-1"); expect("viewer_fill totp", r, "287082"); free(r);
    snprintf(req, sizeof req, "{\"op\":\"viewer_queue_login\",\"viewer\":\"%s\",\"login\":{\"title\":\"Saved\",\"username\":\"bob\",\"password\":\"from-autofill-1\",\"url\":\"https://saved.dev\"}}", viewer);
    r = call(req); expect("viewer_queue_login", r, "\"ok\":true"); free(r);
    snprintf(req, sizeof req, "{\"op\":\"viewer_close\",\"viewer\":\"%s\"}", viewer);
    r = call(req); free(r);

    /* Wrong passphrase, then biometric unlock, then outbox drain on repack. */
    snprintf(req, sizeof req, "{\"op\":\"unlock\",\"private_dir\":\"%s\",\"shared_dir\":\"%s\",\"passphrase\":\"wrong wrong wrong\"}", priv, shared);
    r = call(req); expect("wrong passphrase", r, "\"wrong_passphrase\""); free(r);
    snprintf(req, sizeof req, "{\"op\":\"unlock\",\"private_dir\":\"%s\",\"shared_dir\":\"%s\",\"wrapping_key\":\"%s\"}", priv, shared, key);
    r = call(req); expect("biometric unlock", r, "\"session\""); field(r, "session", sess, sizeof sess); free(r);
    snprintf(req, sizeof req, "{\"op\":\"repack\",\"session\":\"%s\",\"vault\":\"%s\"}", sess, vault);
    r = call(req); expect("outbox drained", r, "\"drained_outbox\":1"); expect("repack count", r, "\"item_count\":2"); free(r);
    snprintf(req, sizeof req, "{\"op\":\"item_trash\",\"session\":\"%s\",\"vault\":\"%s\",\"id\":\"%s\"}", sess, vault, item);
    r = call(req); expect("item_trash", r, "\"ok\":true"); free(r);
    snprintf(req, sizeof req, "{\"op\":\"items\",\"session\":\"%s\",\"vault\":\"%s\",\"trash\":true}", sess, vault);
    r = call(req); expect("trash list", r, item); free(r);
    snprintf(req, sizeof req, "{\"op\":\"lock\",\"session\":\"%s\"}", sess);
    r = call(req); free(r);
    snprintf(req, sizeof req, "{\"op\":\"unlock\",\"private_dir\":\"%s\",\"shared_dir\":\"%s\",\"passphrase\":\"correct horse battery\"}", priv, shared);
    r = call(req); expect("passphrase unlock", r, "\"session\""); free(r);

    if (failures) { fprintf(stderr, "%d failure(s)\n", failures); return 1; }
    printf("all ABI checks passed\n");
    return 0;
}
