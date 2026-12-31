/* Line-oriented driver for the mobile C ABI: reads one JSON request per stdin line, writes the
 * JSON response (`dbf_mobile_call`) as one stdout line. tools/e2e links it against the iOS core
 * (pkg/db_ffi_ios staticlib) and the Android core (pkg/db_ffi host cdylib, as JNA loads it) to
 * run both as devices in the cross-device suite. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern uint64_t dbf_mobile_call(const uint8_t *req_ptr, size_t req_len);
extern uint64_t dbf_response_len(uint64_t resp);
extern int64_t dbf_response_take(uint64_t resp, uint8_t *out_ptr, size_t out_len);

int main(void) {
    size_t cap = 0;
    char *line = NULL;
    ssize_t n;
    setvbuf(stdout, NULL, _IOLBF, 0);
    while ((n = getline(&line, &cap, stdin)) > 0) {
        while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r')) line[--n] = 0;
        if (n == 0) continue;
        uint64_t h = dbf_mobile_call((const uint8_t *)line, (size_t)n);
        memset(line, 0, (size_t)n);
        if (h == 0) { printf("{\"ok\":false,\"error\":\"trap\"}\n"); continue; }
        uint64_t len = dbf_response_len(h);
        char *out = malloc(len + 1);
        if (!out || dbf_response_take(h, (uint8_t *)out, len) != (int64_t)len) { printf("{\"ok\":false,\"error\":\"take\"}\n"); free(out); continue; }
        out[len] = 0;
        for (uint64_t i = 0; i < len; i++) if (out[i] == '\n') out[i] = ' ';
        printf("%s\n", out);
        memset(out, 0, len);
        free(out);
    }
    free(line);
    return 0;
}