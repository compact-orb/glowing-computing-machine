/* SPDX-License-Identifier: MIT */
#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

/* Mock getaddrinfo/freeaddrinfo before including gcm_android_helper.c */
static int g_mock_gai_rc = 0;
static struct addrinfo *g_mock_gai_res = NULL;
static int g_mock_free_calls = 0;

static int mock_getaddrinfo(const char *node, const char *service,
                            const struct addrinfo *hints,
                            struct addrinfo **res)
{
    (void)node;
    (void)service;
    (void)hints;
    if (g_mock_gai_rc != 0) {
        *res = NULL;
        return g_mock_gai_rc;
    }
    *res = g_mock_gai_res;
    return 0;
}

static void mock_freeaddrinfo(struct addrinfo *res)
{
    (void)res;
    g_mock_free_calls++;
}

#define getaddrinfo mock_getaddrinfo
#define freeaddrinfo mock_freeaddrinfo

#include "../src/gcm_android_helper.c"

#undef getaddrinfo
#undef freeaddrinfo

/* ---- Validator tests ---- */

static void test_is_valid_ip_literal(void)
{
    assert(is_valid_ip_literal("127.0.0.1"));
    assert(is_valid_ip_literal("10.255.255.1"));
    assert(is_valid_ip_literal("255.255.255.255"));
    assert(is_valid_ip_literal("::1"));
    assert(is_valid_ip_literal("2001:db8::1"));
    assert(!is_valid_ip_literal(NULL));
    assert(!is_valid_ip_literal(""));
    assert(!is_valid_ip_literal("256.0.0.1"));
    assert(!is_valid_ip_literal("10.0.0.1/24"));
    assert(!is_valid_ip_literal("10.0.0.1 "));
    assert(!is_valid_ip_literal("example.com"));
}

static void test_is_valid_domain_token(void)
{
    char max_dom[254];
    char over_dom[255];

    memset(max_dom, 'a', 253);
    max_dom[253] = '\0';
    memset(over_dom, 'a', 254);
    over_dom[254] = '\0';

    assert(is_valid_domain_token("example.com"));
    assert(is_valid_domain_token("a"));
    assert(is_valid_domain_token(max_dom));
    assert(!is_valid_domain_token(over_dom));
    assert(!is_valid_domain_token(NULL));
    assert(!is_valid_domain_token(""));
    assert(!is_valid_domain_token("bad domain"));
    assert(!is_valid_domain_token("bad\tdomain"));
    assert(!is_valid_domain_token("bad\x7f" "dom"));
}

static void test_parse_netid(void)
{
    int32_t netid = -1;

    assert(parse_netid("100", &netid) && netid == 100);
    assert(parse_netid("65535", &netid) && netid == 65535);
    assert(parse_netid("1024", &netid) && netid == 1024);

    assert(!parse_netid(NULL, &netid));
    assert(!parse_netid("", &netid));
    assert(!parse_netid("0", &netid));
    assert(!parse_netid("99", &netid));
    assert(!parse_netid("65536", &netid));
    assert(!parse_netid("0100", &netid));
    assert(!parse_netid("-100", &netid));
    assert(!parse_netid("100a", &netid));
    assert(!parse_netid("99999999999999999999999999", &netid));
}

static void test_parse_csv(void)
{
    struct string_vec vec = { NULL, 0 };
    char many_ok[GCM_MAX_CSV_ITEMS * 8 + 1];
    char many_over[(GCM_MAX_CSV_ITEMS + 1) * 8 + 1];
    size_t pos = 0;

    assert(parse_csv("", false, is_valid_domain_token, &vec));
    assert(vec.count == 0 && vec.items == NULL);
    assert(!parse_csv("", true, is_valid_ip_literal, &vec));
    assert(!parse_csv(NULL, true, is_valid_ip_literal, &vec));
    assert(parse_csv(NULL, false, is_valid_domain_token, &vec));

    assert(parse_csv("1.1.1.1,2001:db8::1", true, is_valid_ip_literal, &vec));
    assert(vec.count == 2);
    assert(strcmp(vec.items[0], "1.1.1.1") == 0);
    assert(strcmp(vec.items[1], "2001:db8::1") == 0);
    free_string_vec(&vec);

    assert(!parse_csv("1.1.1.1,", true, is_valid_ip_literal, &vec));
    assert(!parse_csv(",1.1.1.1", true, is_valid_ip_literal, &vec));
    assert(!parse_csv("1.1.1.1,,8.8.8.8", true, is_valid_ip_literal, &vec));
    assert(!parse_csv("1.1.1.1,bad-ip", true, is_valid_ip_literal, &vec));
    assert(vec.count == 0 && vec.items == NULL);

    for (int i = 0; i < GCM_MAX_CSV_ITEMS; i++) {
        int n = snprintf(many_ok + pos, sizeof(many_ok) - pos,
                         "%sd%d", i ? "," : "", i);
        assert(n > 0);
        pos += (size_t)n;
    }
    assert(parse_csv(many_ok, true, is_valid_domain_token, &vec));
    assert(vec.count == GCM_MAX_CSV_ITEMS);
    free_string_vec(&vec);

    snprintf(many_over, sizeof(many_over), "%s,extra", many_ok);
    assert(!parse_csv(many_over, true, is_valid_domain_token, &vec));
    assert(vec.count == 0 && vec.items == NULL);
}

static void test_is_valid_hostname(void)
{
    char lbl63[64];
    char lbl64[65];
    char host253[254];
    char host254[255];

    memset(lbl63, 'a', 63);
    lbl63[63] = '\0';
    memset(lbl64, 'a', 64);
    lbl64[64] = '\0';

    /* 4 labels of 62 chars + 3 dots = 251, plus ".a" = 253 */
    snprintf(host253, sizeof(host253), "%.62s.%.62s.%.62s.%.62s.a",
             lbl63, lbl63, lbl63, lbl63);
    assert(strlen(host253) == 253);
    snprintf(host254, sizeof(host254), "%sa", host253);
    assert(strlen(host254) == 254);

    assert(is_valid_hostname("a"));
    assert(is_valid_hostname("api.windscribe.com"));
    assert(is_valid_hostname("a-1.b-2.example"));
    assert(is_valid_hostname(lbl63));
    assert(is_valid_hostname(host253));

    assert(!is_valid_hostname(NULL));
    assert(!is_valid_hostname(""));
    assert(!is_valid_hostname(lbl64));
    assert(!is_valid_hostname(host254));
    assert(!is_valid_hostname(".example.com"));
    assert(!is_valid_hostname("example.com."));
    assert(!is_valid_hostname("-example.com"));
    assert(!is_valid_hostname("example.com-"));
    assert(!is_valid_hostname("a..b.com"));
    assert(!is_valid_hostname("a.-b.com"));
    assert(!is_valid_hostname("a.b-.com"));
    assert(!is_valid_hostname("bad_host.com"));
    assert(!is_valid_hostname("bad host"));
}

/* ---- Fake Binder vtable tests ---- */

enum fake_op_kind {
    OP_INT32,
    OP_STR,
    OP_STR_ARR
};

struct fake_op {
    enum fake_op_kind kind;
    int32_t pos;
    int32_t int_val;
    char str_val[64];
    int32_t arr_count;
    char arr_items[4][32];
};

struct AParcel {
    int32_t pos;
    int32_t size;
    int32_t ints[32];
    int32_t int_offsets[32];
    int32_t int_count;
    struct fake_op ops[32];
    int32_t op_count;
    int32_t backpatch_pos;
    int32_t backpatch_val;
    int32_t final_pos;
    bool backpatched;
};

struct AStatus {
    bool ok;
    binder_exception_t exc;
    int32_t sse;
    binder_status_t st;
    const char *msg;
};

struct AIBinder {
    int dummy;
};

static struct {
    int live_parcels;
    int live_statuses;
    int prepare_fail;
    int write_fail_at;
    int write_calls;
    int transact_fail;
    int read_status_fail;
    transaction_code_t last_tx_code;
    struct AParcel captured_in;
    struct AStatus next_status;
} g_fb;

static void fake_binder_reset(void)
{
    memset(&g_fb, 0, sizeof(g_fb));
    g_fb.next_status.ok = true;
}

static binder_status_t fb_prepare(AIBinder *b, AParcel **in)
{
    (void)b;
    if (g_fb.prepare_fail)
        return -ENOMEM;
    *in = calloc(1, sizeof(**in));
    assert(*in != NULL);
    g_fb.live_parcels++;
    return GCM_STATUS_OK;
}

static void fb_parcel_delete(AParcel *p)
{
    if (!p)
        return;
    g_fb.live_parcels--;
    free(p);
}

static int32_t fb_get_pos(const AParcel *p)
{
    return p ? p->pos : -1;
}

static binder_status_t fb_set_pos(const AParcel *p_const, int32_t pos)
{
    AParcel *p = (AParcel *)p_const;

    if (!p || pos < 0)
        return -EINVAL;
    p->pos = pos;
    p->final_pos = pos;
    return GCM_STATUS_OK;
}

static binder_status_t fb_write_int32(AParcel *p, int32_t val)
{
    g_fb.write_calls++;
    if (g_fb.write_fail_at > 0 && g_fb.write_calls == g_fb.write_fail_at)
        return -EIO;

    if (p->pos < p->size) {
        p->backpatched = true;
        p->backpatch_pos = p->pos;
        p->backpatch_val = val;
        for (int32_t i = 0; i < p->int_count; i++) {
            if (p->int_offsets[i] == p->pos)
                p->ints[i] = val;
        }
    } else {
        assert(p->int_count < 32);
        p->int_offsets[p->int_count] = p->pos;
        p->ints[p->int_count] = val;
        p->int_count++;
        assert(p->op_count < 32);
        p->ops[p->op_count].kind = OP_INT32;
        p->ops[p->op_count].pos = p->pos;
        p->ops[p->op_count].int_val = val;
        p->op_count++;
    }
    p->pos += 4;
    if (p->pos > p->size)
        p->size = p->pos;
    return GCM_STATUS_OK;
}

static binder_status_t fb_write_str(
    AParcel *p, const char *s, int32_t len)
{
    struct fake_op *op;

    g_fb.write_calls++;
    if (g_fb.write_fail_at > 0 && g_fb.write_calls == g_fb.write_fail_at)
        return -EIO;
    assert(p->op_count < 32);
    op = &p->ops[p->op_count++];
    op->kind = OP_STR;
    op->pos = p->pos;
    op->int_val = len;
    if (s && len > 0) {
        size_t cp = (size_t)len < sizeof(op->str_val) - 1
            ? (size_t)len : sizeof(op->str_val) - 1;
        memcpy(op->str_val, s, cp);
        op->str_val[cp] = '\0';
    }
    p->pos += 4 + (len > 0 ? len : 0);
    if (p->pos > p->size)
        p->size = p->pos;
    return GCM_STATUS_OK;
}

static binder_status_t fb_write_str_arr(
    AParcel *p, const void *arr, int32_t len,
    AParcel_stringArrayElementGetter getter)
{
    struct fake_op *op;

    g_fb.write_calls++;
    if (g_fb.write_fail_at > 0 && g_fb.write_calls == g_fb.write_fail_at)
        return -EIO;
    assert(arr != NULL);
    assert(p->op_count < 32);
    op = &p->ops[p->op_count++];
    op->kind = OP_STR_ARR;
    op->pos = p->pos;
    op->arr_count = len;
    p->pos += 4;
    for (int32_t i = 0; i < len; i++) {
        int32_t slen = 0;
        const char *s = getter(arr, (size_t)i, &slen);
        assert(s != NULL && slen >= 0);
        if (i < 4) {
            size_t cp = (size_t)slen < sizeof(op->arr_items[i]) - 1
                ? (size_t)slen : sizeof(op->arr_items[i]) - 1;
            memcpy(op->arr_items[i], s, cp);
            op->arr_items[i][cp] = '\0';
        }
        p->pos += 4 + slen;
    }
    if (p->pos > p->size)
        p->size = p->pos;
    return GCM_STATUS_OK;
}

static binder_status_t fb_transact(
    AIBinder *b, transaction_code_t code,
    AParcel **in, AParcel **out, binder_flags_t flags)
{
    (void)b;
    (void)flags;
    g_fb.last_tx_code = code;
    g_fb.captured_in = **in;
    fb_parcel_delete(*in);
    *in = NULL;
    if (g_fb.transact_fail) {
        *out = NULL;
        return -EPIPE;
    }
    *out = calloc(1, sizeof(**out));
    assert(*out != NULL);
    g_fb.live_parcels++;
    return GCM_STATUS_OK;
}

static binder_status_t fb_read_status(const AParcel *p, AStatus **st)
{
    (void)p;
    if (g_fb.read_status_fail)
        return -EIO;
    *st = calloc(1, sizeof(**st));
    assert(*st != NULL);
    **st = g_fb.next_status;
    g_fb.live_statuses++;
    return GCM_STATUS_OK;
}

static bool fb_status_is_ok(const AStatus *st) { return st->ok; }
static void fb_status_delete(AStatus *st)
{
    if (!st)
        return;
    g_fb.live_statuses--;
    free(st);
}
static binder_exception_t fb_status_exc(const AStatus *st) { return st->exc; }
static int32_t fb_status_sse(const AStatus *st) { return st->sse; }
static const char *fb_status_msg(const AStatus *st) { return st->msg; }
static binder_status_t fb_status_st(const AStatus *st) { return st->st; }

static struct binder_ndk_api make_fake_api(void)
{
    struct binder_ndk_api api;

    memset(&api, 0, sizeof(api));
    api.AIBinder_prepareTransaction = fb_prepare;
    api.AIBinder_transact = fb_transact;
    api.AParcel_readStatusHeader = fb_read_status;
    api.AParcel_delete = fb_parcel_delete;
    api.AParcel_setDataPosition = fb_set_pos;
    api.AParcel_getDataPosition = fb_get_pos;
    api.AParcel_writeInt32 = fb_write_int32;
    api.AParcel_writeStringArray = fb_write_str_arr;
    api.AParcel_writeString = fb_write_str;
    api.AStatus_isOk = fb_status_is_ok;
    api.AStatus_delete = fb_status_delete;
    api.AStatus_getExceptionCode = fb_status_exc;
    api.AStatus_getServiceSpecificError = fb_status_sse;
    api.AStatus_getMessage = fb_status_msg;
    api.AStatus_getStatus = fb_status_st;
    return api;
}

static void test_check_binder_status(void)
{
    struct binder_ndk_api api = make_fake_api();
    struct AStatus st;

    assert(check_binder_status(&api, NULL, "op", true) == 1);

    memset(&st, 0, sizeof(st));
    st.ok = true;
    assert(check_binder_status(&api, &st, "op", false) == 0);

    st.ok = false;
    st.exc = GCM_EX_TRANSACTION_FAILED;
    st.st = GCM_STATUS_ALREADY_EXISTS;
    assert(check_binder_status(&api, &st, "op", true) == 0);
    assert(check_binder_status(&api, &st, "op", false) == 1);

    st.st = -EIO;
    assert(check_binder_status(&api, &st, "op", true) == 1);

    st.exc = GCM_EX_SERVICE_SPECIFIC;
    st.sse = EEXIST;
    st.msg = "exists";
    assert(check_binder_status(&api, &st, "op", true) == 0);
    assert(check_binder_status(&api, &st, "op", false) == 1);

    st.sse = -EEXIST;
    assert(check_binder_status(&api, &st, "op", true) == 0);

    st.sse = EINVAL;
    assert(check_binder_status(&api, &st, "op", true) == 1);

    st.exc = -3;
    st.msg = NULL;
    assert(check_binder_status(&api, &st, "op", true) == 1);
}

static void test_create_network_cache(void)
{
    struct binder_ndk_api api = make_fake_api();
    struct AIBinder binder = { 1 };

    fake_binder_reset();
    assert(create_network_cache(&api, &binder, 123) == 0);
    assert(g_fb.last_tx_code == GCM_TX_CREATE_NETWORK_CACHE);
    assert(g_fb.captured_in.int_count == 1);
    assert(g_fb.captured_in.ints[0] == 123);
    assert(g_fb.live_parcels == 0 && g_fb.live_statuses == 0);

    /* EEXIST is tolerated for create_network_cache */
    fake_binder_reset();
    g_fb.next_status.ok = false;
    g_fb.next_status.exc = GCM_EX_TRANSACTION_FAILED;
    g_fb.next_status.st = GCM_STATUS_ALREADY_EXISTS;
    assert(create_network_cache(&api, &binder, 123) == 0);
    assert(g_fb.live_parcels == 0 && g_fb.live_statuses == 0);

    /* Error cleanup paths */
    fake_binder_reset();
    g_fb.prepare_fail = 1;
    assert(create_network_cache(&api, &binder, 123) == 1);
    assert(g_fb.live_parcels == 0 && g_fb.live_statuses == 0);

    fake_binder_reset();
    g_fb.write_fail_at = 1;
    assert(create_network_cache(&api, &binder, 123) == 1);
    assert(g_fb.live_parcels == 0 && g_fb.live_statuses == 0);

    fake_binder_reset();
    g_fb.transact_fail = 1;
    assert(create_network_cache(&api, &binder, 123) == 1);
    assert(g_fb.live_parcels == 0 && g_fb.live_statuses == 0);

    fake_binder_reset();
    g_fb.read_status_fail = 1;
    assert(create_network_cache(&api, &binder, 123) == 1);
    assert(g_fb.live_parcels == 0 && g_fb.live_statuses == 0);
}

static void test_set_resolver_configuration(void)
{
    struct binder_ndk_api api = make_fake_api();
    struct AIBinder binder = { 1 };
    char *srv_arr[] = { "10.255.255.1", "10.255.255.2" };
    char *dom_arr[] = { "example.com" };
    struct string_vec servers = { srv_arr, 2 };
    struct string_vec domains = { dom_arr, 1 };
    struct string_vec empty_domains = { NULL, 0 };

    /* Full parcel with servers and domains */
    fake_binder_reset();
    assert(set_resolver_configuration(
               &api, &binder, 200, &servers, &domains) == 0);
    assert(g_fb.last_tx_code == GCM_TX_SET_RESOLVER_CONFIGURATION);
    assert(g_fb.live_parcels == 0 && g_fb.live_statuses == 0);

    /* Verify ResolverParamsParcel field order and values */
    assert(g_fb.captured_in.op_count == 14);
    assert(g_fb.captured_in.ops[0].kind == OP_INT32);
    assert(g_fb.captured_in.ops[0].int_val == 1);
    assert(g_fb.captured_in.ops[1].kind == OP_INT32);
    assert(g_fb.captured_in.ops[2].int_val == 200);
    assert(g_fb.captured_in.ops[3].int_val == GCM_DNS_SAMPLE_VALIDITY_SEC);
    assert(g_fb.captured_in.ops[4].int_val == GCM_DNS_SUCCESS_THRESHOLD);
    assert(g_fb.captured_in.ops[5].int_val == GCM_DNS_MIN_SAMPLES);
    assert(g_fb.captured_in.ops[6].int_val == GCM_DNS_MAX_SAMPLES);
    assert(g_fb.captured_in.ops[7].int_val == GCM_DNS_BASE_TIMEOUT_MSEC);
    assert(g_fb.captured_in.ops[8].int_val == GCM_DNS_RETRY_COUNT);

    assert(g_fb.captured_in.ops[9].kind == OP_STR_ARR);
    assert(g_fb.captured_in.ops[9].arr_count == 2);
    assert(strcmp(g_fb.captured_in.ops[9].arr_items[0], "10.255.255.1") == 0);
    assert(strcmp(g_fb.captured_in.ops[9].arr_items[1], "10.255.255.2") == 0);

    assert(g_fb.captured_in.ops[10].kind == OP_STR_ARR);
    assert(g_fb.captured_in.ops[10].arr_count == 1);
    assert(strcmp(g_fb.captured_in.ops[10].arr_items[0], "example.com") == 0);

    assert(g_fb.captured_in.ops[11].kind == OP_STR);
    assert(g_fb.captured_in.ops[11].int_val == 0);

    assert(g_fb.captured_in.ops[12].kind == OP_STR_ARR);
    assert(g_fb.captured_in.ops[12].arr_count == 0);
    assert(g_fb.captured_in.ops[13].kind == OP_STR_ARR);
    assert(g_fb.captured_in.ops[13].arr_count == 0);

    /* Verify size-prefix backpatching */
    assert(g_fb.captured_in.backpatched);
    assert(g_fb.captured_in.backpatch_pos == 4);
    assert(g_fb.captured_in.backpatch_val == g_fb.captured_in.size - 4);
    assert(g_fb.captured_in.ints[1] == g_fb.captured_in.size - 4);
    assert(g_fb.captured_in.final_pos == g_fb.captured_in.size);

    /* Empty domains list uses non-NULL placeholder pointer and count 0 */
    fake_binder_reset();
    assert(set_resolver_configuration(
               &api, &binder, 201, &servers, &empty_domains) == 0);
    assert(g_fb.captured_in.ops[10].kind == OP_STR_ARR);
    assert(g_fb.captured_in.ops[10].arr_count == 0);
    assert(g_fb.live_parcels == 0 && g_fb.live_statuses == 0);

    /* Write failure cleanup */
    for (int step = 1; step <= 14; step++) {
        fake_binder_reset();
        g_fb.write_fail_at = step;
        assert(set_resolver_configuration(
                   &api, &binder, 200, &servers, &domains) == 1);
        assert(g_fb.live_parcels == 0 && g_fb.live_statuses == 0);
    }

    /* Transact and status error cleanup */
    fake_binder_reset();
    g_fb.transact_fail = 1;
    assert(set_resolver_configuration(
               &api, &binder, 200, &servers, &domains) == 1);
    assert(g_fb.live_parcels == 0 && g_fb.live_statuses == 0);

    fake_binder_reset();
    g_fb.read_status_fail = 1;
    assert(set_resolver_configuration(
               &api, &binder, 200, &servers, &domains) == 1);
    assert(g_fb.live_parcels == 0 && g_fb.live_statuses == 0);
}

/* ---- cmd_resolve IPv4 deduplication tests ---- */

static void test_cmd_resolve(void)
{
    struct sockaddr_in addrs[4];
    struct sockaddr_in6 addr6;
    struct addrinfo nodes[5];
    char *argv_ok[] = { "helper", "resolve", "api.example.com" };
    char *argv_bad[] = { "helper", "resolve", "bad..host" };
    char *argv_short[] = { "helper", "resolve" };
    int pipefd[2];
    int saved_stdout;
    char outbuf[256];
    ssize_t nread;

    assert(cmd_resolve(2, argv_short) == 1);
    assert(cmd_resolve(3, argv_bad) == 1);

    /* getaddrinfo failure */
    g_mock_gai_rc = EAI_NONAME;
    g_mock_gai_res = NULL;
    assert(cmd_resolve(3, argv_ok) == 1);

    /* 0 IPv4 addresses (only IPv6 entry) */
    memset(&addr6, 0, sizeof(addr6));
    addr6.sin6_family = AF_INET6;
    memset(&nodes[0], 0, sizeof(nodes[0]));
    nodes[0].ai_family = AF_INET6;
    nodes[0].ai_addr = (struct sockaddr *)&addr6;
    nodes[0].ai_addrlen = sizeof(addr6);
    g_mock_gai_rc = 0;
    g_mock_gai_res = &nodes[0];
    g_mock_free_calls = 0;
    assert(cmd_resolve(3, argv_ok) == 1);
    assert(g_mock_free_calls == 1);

    /* Deduplicate repeated IPv4 addresses and ignore IPv6 */
    memset(addrs, 0, sizeof(addrs));
    memset(nodes, 0, sizeof(nodes));
    for (int i = 0; i < 4; i++)
        addrs[i].sin_family = AF_INET;
    assert(inet_pton(AF_INET, "10.255.255.1", &addrs[0].sin_addr) == 1);
    assert(inet_pton(AF_INET, "10.255.255.2", &addrs[1].sin_addr) == 1);
    assert(inet_pton(AF_INET, "10.255.255.1", &addrs[2].sin_addr) == 1);
    assert(inet_pton(AF_INET, "10.255.255.3", &addrs[3].sin_addr) == 1);

    nodes[0].ai_family = AF_INET;
    nodes[0].ai_addr = (struct sockaddr *)&addrs[0];
    nodes[0].ai_addrlen = sizeof(addrs[0]);
    nodes[0].ai_next = &nodes[1];

    nodes[1].ai_family = AF_INET;
    nodes[1].ai_addr = (struct sockaddr *)&addrs[1];
    nodes[1].ai_addrlen = sizeof(addrs[1]);
    nodes[1].ai_next = &nodes[2];

    nodes[2].ai_family = AF_INET6;
    nodes[2].ai_addr = (struct sockaddr *)&addr6;
    nodes[2].ai_addrlen = sizeof(addr6);
    nodes[2].ai_next = &nodes[3];

    nodes[3].ai_family = AF_INET;
    nodes[3].ai_addr = (struct sockaddr *)&addrs[2];
    nodes[3].ai_addrlen = sizeof(addrs[2]);
    nodes[3].ai_next = &nodes[4];

    nodes[4].ai_family = AF_INET;
    nodes[4].ai_addr = (struct sockaddr *)&addrs[3];
    nodes[4].ai_addrlen = sizeof(addrs[3]);
    nodes[4].ai_next = NULL;

    assert(pipe(pipefd) == 0);
    fflush(stdout);
    saved_stdout = dup(STDOUT_FILENO);
    assert(saved_stdout >= 0);
    assert(dup2(pipefd[1], STDOUT_FILENO) >= 0);
    close(pipefd[1]);

    g_mock_gai_rc = 0;
    g_mock_gai_res = &nodes[0];
    g_mock_free_calls = 0;
    assert(cmd_resolve(3, argv_ok) == 0);
    fflush(stdout);
    assert(dup2(saved_stdout, STDOUT_FILENO) >= 0);
    close(saved_stdout);

    nread = read(pipefd[0], outbuf, sizeof(outbuf) - 1);
    close(pipefd[0]);
    assert(nread > 0);
    outbuf[nread] = '\0';
    assert(strcmp(outbuf, "10.255.255.1\n10.255.255.2\n10.255.255.3\n") == 0);
    assert(g_mock_free_calls == 1);
}

/* ---- Subprocess CLI + mock libbinder_ndk.so tests ---- */

static int run_helper_cli(const char *bin, char *const argv[],
                          const char *mode, const char *log_path)
{
    pid_t pid = fork();
    int status = 0;

    assert(pid >= 0);
    if (pid == 0) {
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            dup2(devnull, STDOUT_FILENO);
            dup2(devnull, STDERR_FILENO);
            close(devnull);
        }
        if (mode)
            setenv("GCM_MOCK_BINDER_MODE", mode, 1);
        else
            unsetenv("GCM_MOCK_BINDER_MODE");
        if (log_path)
            setenv("GCM_MOCK_BINDER_LOG", log_path, 1);
        else
            unsetenv("GCM_MOCK_BINDER_LOG");
        execv(bin, argv);
        _exit(127);
    }
    assert(waitpid(pid, &status, 0) == pid);
    assert(WIFEXITED(status));
    return WEXITSTATUS(status);
}

static void test_cli_and_mock_binder(const char *bin)
{
    char log_path[] = "/tmp/gcm_mock_binder_XXXXXX";
    int fd;
    FILE *fp;
    char buf[256];
    size_t n;

    char *a_help[] = { "gcm-android-helper", "--help", NULL };
    char *a_h[] = { "gcm-android-helper", "-h", NULL };
    char *a_none[] = { "gcm-android-helper", NULL };
    char *a_bad[] = { "gcm-android-helper", "bogus", NULL };
    char *a_res_bad[] = { "gcm-android-helper", "resolve", "bad..host", NULL };
    char *a_dns_bad_id[] = {
        "gcm-android-helper", "dns-set", "99", "1.1.1.1", NULL
    };
    char *a_dns_bad_ip[] = {
        "gcm-android-helper", "dns-set", "100", "not-an-ip", NULL
    };
    char *a_dns_ok[] = {
        "gcm-android-helper", "dns-set", "100", "10.255.255.1", NULL
    };
    char *a_dns_dom[] = {
        "gcm-android-helper", "dns-set", "100",
        "10.255.255.1,10.255.255.2", "example.com,corp.local", NULL
    };

    assert(run_helper_cli(bin, a_help, NULL, NULL) == 0);
    assert(run_helper_cli(bin, a_h, NULL, NULL) == 0);
    assert(run_helper_cli(bin, a_none, NULL, NULL) == 1);
    assert(run_helper_cli(bin, a_bad, NULL, NULL) == 1);
    assert(run_helper_cli(bin, a_res_bad, NULL, NULL) == 1);
    assert(run_helper_cli(bin, a_dns_bad_id, NULL, NULL) == 1);
    assert(run_helper_cli(bin, a_dns_bad_ip, NULL, NULL) == 1);

    fd = mkstemp(log_path);
    assert(fd >= 0);
    close(fd);

    assert(run_helper_cli(bin, a_dns_ok, "ok", log_path) == 0);
    fp = fopen(log_path, "r");
    assert(fp != NULL);
    n = fread(buf, 1, sizeof(buf) - 1, fp);
    fclose(fp);
    buf[n] = '\0';
    assert(strstr(buf, "TX 8 ") != NULL);
    assert(strstr(buf, "TX 3 ") != NULL);
    unlink(log_path);

    assert(run_helper_cli(bin, a_dns_dom, "eexist_tx", NULL) == 0);
    assert(run_helper_cli(bin, a_dns_ok, "eexist_sse", NULL) == 0);
    assert(run_helper_cli(bin, a_dns_ok, "no_service", NULL) == 1);
    assert(run_helper_cli(bin, a_dns_ok, "create_fail", NULL) == 1);
    assert(run_helper_cli(bin, a_dns_ok, "set_fail", NULL) == 1);
    assert(run_helper_cli(bin, a_dns_ok, "tx_fail", NULL) == 1);
}

static void test_print_usage_and_dns_set_validation(void)
{
    FILE *fp = tmpfile();
    char buf[512];
    size_t n;
    char *bad_argc[] = { "h", "dns-set", "100" };
    char *bad_netid[] = { "h", "dns-set", "99", "1.1.1.1" };
    char *bad_srv[] = { "h", "dns-set", "100", "bad" };
    char *bad_dom[] = { "h", "dns-set", "100", "1.1.1.1", "bad domain" };
    char *bad_ti_argc[] = { "h", "termux-install", "/tmp/src" };
    char *bad_ti_src[] = {
        "h", "termux-install", "/nonexistent/gcm-src", "/nonexistent/termux/usr"
    };
    char *bad_tu_argc[] = { "h", "termux-uninstall" };
    char *bad_tu_rel[] = { "h", "termux-uninstall", "relative/usr" };
    char *missing_tu[] = { "h", "termux-uninstall", "/nonexistent/termux/usr" };

    assert(fp != NULL);
    print_usage(fp, "gcm-android-helper");
    rewind(fp);
    n = fread(buf, 1, sizeof(buf) - 1, fp);
    fclose(fp);
    buf[n] = '\0';
    assert(strstr(buf, "dns-set") != NULL);
    assert(strstr(buf, "resolve") != NULL);
    assert(strstr(buf, "termux-install") != NULL);
    assert(strstr(buf, "termux-uninstall") != NULL);

    assert(cmd_dns_set(3, bad_argc) == 1);
    assert(cmd_dns_set(4, bad_netid) == 1);
    assert(cmd_dns_set(4, bad_srv) == 1);
    assert(cmd_dns_set(5, bad_dom) == 1);

    assert(cmd_termux_install(3, bad_ti_argc) == 1);
    assert(cmd_termux_install(4, bad_ti_src) == 1);
    assert(cmd_termux_uninstall(2, bad_tu_argc) == 1);
    assert(cmd_termux_uninstall(3, bad_tu_rel) == 1);
    assert(cmd_termux_uninstall(3, missing_tu) == 0);
}

int main(int argc, char **argv)
{
    test_is_valid_ip_literal();
    test_is_valid_domain_token();
    test_parse_netid();
    test_parse_csv();
    test_is_valid_hostname();
    test_check_binder_status();
    test_create_network_cache();
    test_set_resolver_configuration();
    test_cmd_resolve();
    test_print_usage_and_dns_set_validation();
    if (argc > 1 && argv[1][0] != '\0')
        test_cli_and_mock_binder(argv[1]);
    printf("PASS: gcm_android_helper C unit and mock Binder tests.\n");
    return 0;
}
