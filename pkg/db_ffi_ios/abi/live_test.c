/* Live pairing + sync test for the mobile C ABI against the deadbolt CLI over blood-p2p.
 * A CLI vault hosts a four-word code, the mobile core joins it (vault_join), syncs the
 * CLI's item down while `deadbolt listen` runs, writes an item and syncs it back up.
 * Usage: live_test <scratch-dir> <deadbolt-cli>   (exit 0 on success)
 * DEADBOLT_RELAY (prod, dev or a ws(s):// URL) picks the relay for both sides. */
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include "deadbolt.h"

static const char *cli;
static char cli_dir[1024];

static char *call(const char *req) {
    uint64_t h = dbf_mobile_call((const uint8_t *)req, strlen(req));
    if (h == 0) {
        fprintf(stderr, "dbf_mobile_call trapped (%d): %s\n", dbf_rt_last_trap_code(), dbf_rt_last_trap_msg());
        exit(2);
    }
    uint64_t n = dbf_response_len(h);
    char *out = malloc(n + 1);
    if (dbf_response_take(h, (uint8_t *)out, n) != (int64_t)n) { fprintf(stderr, "take failed\n"); exit(2); }
    out[n] = 0;
    return out;
}

static void need(const char *what, const char *resp, const char *needle) {
    if (!strstr(resp, needle)) { fprintf(stderr, "FAIL %s: missing %s in %s\n", what, needle, resp); exit(1); }
    printf("ok   %s\n", what);
}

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

/* Starts the CLI with `args`; its stdout+stderr come back on *fd_out when fd_out is set. */
static pid_t spawn(char *const args[], int *fd_out) {
    int fds[2];
    if (fd_out && pipe(fds) != 0) { perror("pipe"); exit(2); }
    pid_t pid = fork();
    if (pid < 0) { perror("fork"); exit(2); }
    if (pid == 0) {
        if (fd_out) { dup2(fds[1], 1); dup2(fds[1], 2); close(fds[0]); close(fds[1]); }
        execv(cli, args);
        perror("execv");
        _exit(127);
    }
    if (fd_out) { close(fds[1]); *fd_out = fds[0]; }
    return pid;
}

/* Runs the CLI to completion and returns its combined output (exit on failure). */
static char *run(char *const args[]) {
    int fd;
    pid_t pid = spawn(args, &fd);
    size_t cap = 4096, len = 0;
    char *buf = malloc(cap);
    ssize_t n;
    while ((n = read(fd, buf + len, cap - len - 1)) > 0) {
        len += (size_t)n;
        if (cap - len < 512) { cap *= 2; buf = realloc(buf, cap); }
    }
    buf[len] = 0;
    close(fd);
    int st = 0;
    waitpid(pid, &st, 0);
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) { fprintf(stderr, "deadbolt %s %s failed:\n%s\n", args[1], args[2] ? args[2] : "", buf); exit(1); }
    return buf;
}

static int has_item(const char *sess, const char *vault, const char *title) {
    char req[1024], pat[256];
    snprintf(req, sizeof req, "{\"op\":\"items\",\"session\":\"%s\",\"vault\":\"%s\"}", sess, vault);
    snprintf(pat, sizeof pat, "\"label\":\"%s\"", title);
    char *r = call(req);
    int found = strstr(r, pat) != NULL;
    free(r);
    return found;
}

static int sync_until(const char *sess, const char *vault, const char *relay, const char *title) {
    char req[1024];
    for (int attempt = 0; attempt < 8; attempt++) {
        snprintf(req, sizeof req, "{\"op\":\"sync\",\"session\":\"%s\",\"vault\":\"%s\",\"relay\":\"%s\",\"timeout_ms\":20000}", sess, vault, relay);
        char *r = call(req);
        printf("     sync %d: %s\n", attempt, r);
        int ok = strstr(r, "\"ok\":true") != NULL;
        free(r);
        if (ok && (!title || has_item(sess, vault, title))) return 1;
        sleep(2);
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 3) { fprintf(stderr, "usage: live_test <dir> <deadbolt-cli>\n"); return 2; }
    cli = argv[2];
    const char *relay = getenv("DEADBOLT_RELAY") ? getenv("DEADBOLT_RELAY") : "";
    char priv[1024], shared[1024], reg[1024], req[4096], sess[64], vault[128], code[128], line[512];
    snprintf(cli_dir, sizeof cli_dir, "%s/cli", argv[1]);
    snprintf(priv, sizeof priv, "%s/phone/private", argv[1]);
    snprintf(shared, sizeof shared, "%s/phone/shared", argv[1]);
    snprintf(reg, sizeof reg, "%s/registry.dbv", argv[1]);
    setenv("DEADBOLT_REGISTRY", reg, 1);
    setenv("DEADBOLT_PASSWORD", "cli live passphrase", 1);
    signal(SIGPIPE, SIG_IGN);

    char *out = run((char *const[]){"deadbolt", "init", "--vault", cli_dir, NULL});
    char sk[128] = {0};
    const char *p = strstr(out, "secret_key: ");
    if (!p) { fprintf(stderr, "no secret key from init:\n%s\n", out); return 1; }
    sscanf(p + 12, "%127s", sk);
    setenv("DEADBOLT_SECRET_KEY", sk, 1);
    free(out);
    printf("ok   cli init\n");
    free(run((char *const[]){"deadbolt", "add", "--vault", cli_dir, "--title", "From CLI", "--username", "cli", "--password", "cli-pass-1", NULL}));
    printf("ok   cli add\n");

    int fd;
    pid_t host = spawn((char *const[]){"deadbolt", "pair", "host", "--vault", cli_dir, "--timeout-ms", "120000", NULL}, &fd);
    FILE *hf = fdopen(fd, "r");
    code[0] = 0;
    while (fgets(line, sizeof line, hf)) {
        fputs(line, stderr);
        if (strncmp(line, "pair code: ", 11) == 0) { sscanf(line + 11, "%127s", code); break; }
    }
    if (!code[0]) { fprintf(stderr, "no pair code from the CLI\n"); return 1; }
    printf("ok   cli pair host code\n");

    snprintf(req, sizeof req, "{\"op\":\"device_setup\",\"private_dir\":\"%s\",\"shared_dir\":\"%s\",\"passphrase\":\"phone live passphrase\",\"device_name\":\"Live iPhone\",\"fast_kdf\":true}", priv, shared);
    char *r = call(req); need("device_setup", r, "\"session\""); field(r, "session", sess, sizeof sess); free(r);
    snprintf(req, sizeof req, "{\"op\":\"vault_join\",\"session\":\"%s\",\"name\":\"CLI vault\",\"code\":\"%s\",\"relay\":\"%s\"}", sess, code, relay);
    r = call(req); need("vault_join", r, "\"id\""); field(r, "id", vault, sizeof vault); free(r);
    while (fgets(line, sizeof line, hf)) fputs(line, stderr);
    fclose(hf);
    int st = 0;
    waitpid(host, &st, 0);
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) { fprintf(stderr, "pair host exited %d\n", st); return 1; }
    printf("ok   cli pair host enrolled the phone\n");
    snprintf(req, sizeof req, "{\"op\":\"devices\",\"session\":\"%s\",\"vault\":\"%s\"}", sess, vault);
    r = call(req); need("two devices", r, "\"is_this_device\":false"); free(r);

    pid_t listen = spawn((char *const[]){"deadbolt", "listen", "--vault", cli_dir, "--timeout-ms", "180000", NULL}, NULL);
    sleep(3);
    if (!sync_until(sess, vault, relay, "From CLI")) { fprintf(stderr, "FAIL CLI item never synced down\n"); kill(listen, SIGTERM); return 1; }
    printf("ok   sync down: From CLI\n");

    snprintf(req, sizeof req, "{\"op\":\"item_create\",\"session\":\"%s\",\"vault\":\"%s\",\"kind\":\"login\",\"title\":\"From phone\","
        "\"fields\":[{\"name\":\"username\",\"value\":\"phone\"},{\"name\":\"password\",\"value\":\"phone-pass-1\"}]}", sess, vault);
    r = call(req); need("item_create", r, "\"id\""); free(r);
    int pushed = 0;
    for (int attempt = 0; attempt < 4 && !pushed; attempt++) {
        if (!sync_until(sess, vault, relay, NULL)) break;
        out = run((char *const[]){"deadbolt", "list", "--vault", cli_dir, NULL});
        pushed = strstr(out, "From phone") != NULL;
        if (!pushed) fprintf(stderr, "     cli list after sync %d:\n%s", attempt, out);
        free(out);
    }
    kill(listen, SIGTERM);
    waitpid(listen, NULL, 0);
    if (!pushed) { fprintf(stderr, "FAIL phone item never reached the CLI\n"); return 1; }
    printf("ok   sync up: From phone in deadbolt list\n");
    printf("live pairing + sync passed\n");
    return 0;
}