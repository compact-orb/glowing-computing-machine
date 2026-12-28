/* SPDX-License-Identifier: MIT */
#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

/*
 * Stable AIDL / libbinder_ndk.so ABI definitions (Android 11+, API 30+).
 * Loaded via dlopen("libbinder_ndk.so", RTLD_NOW | RTLD_LOCAL) to avoid
 * compile-time coupling to private AIDL headers across Android 11..16.
 */
enum {
    GCM_STATUS_OK = 0,
    GCM_STATUS_ALREADY_EXISTS = -EEXIST
};

enum {
    GCM_EX_SERVICE_SPECIFIC = -8,
    GCM_EX_TRANSACTION_FAILED = -129
};

enum {
    GCM_MAX_CSV_ITEMS = 64
};

enum {
    GCM_FIRST_CALL_TRANSACTION = 0x00000001u
};

/* IDnsResolver.aidl transaction indices (1-based: 3 and 8). */
enum {
    /* IDnsResolver.setResolverConfiguration (index 3) */
    GCM_TX_SET_RESOLVER_CONFIGURATION = GCM_FIRST_CALL_TRANSACTION + 2u,
    /* IDnsResolver.createNetworkCache (index 8) */
    GCM_TX_CREATE_NETWORK_CACHE = GCM_FIRST_CALL_TRANSACTION + 7u
};

enum {
    GCM_DNS_SAMPLE_VALIDITY_SEC = 1800,
    GCM_DNS_SUCCESS_THRESHOLD = 25,
    GCM_DNS_MIN_SAMPLES = 8,
    GCM_DNS_MAX_SAMPLES = 8,
    GCM_DNS_BASE_TIMEOUT_MSEC = 5000,
    GCM_DNS_RETRY_COUNT = 2
};

typedef struct AIBinder AIBinder;
typedef struct AParcel AParcel;
typedef struct AStatus AStatus;
typedef struct AIBinder_Class AIBinder_Class;

typedef int32_t binder_status_t;
typedef int32_t binder_exception_t;
typedef uint32_t transaction_code_t;
typedef uint32_t binder_flags_t;

typedef void *(*AIBinder_Class_onCreate)(void *args);
typedef void (*AIBinder_Class_onDestroy)(void *userData);
typedef binder_status_t (*AIBinder_Class_onTransact)(
    AIBinder *binder, transaction_code_t code, const AParcel *in, AParcel *out);
typedef const char *(*AParcel_stringArrayElementGetter)(
    const void *arrayData, size_t index, int32_t *outLength);

struct binder_ndk_api {
    void *handle;
    AIBinder_Class *(*AIBinder_Class_define)(
        const char *interfaceDescriptor,
        AIBinder_Class_onCreate onCreate,
        AIBinder_Class_onDestroy onDestroy,
        AIBinder_Class_onTransact onTransact);
    bool (*AIBinder_associateClass)(
        AIBinder *binder, const AIBinder_Class *clazz);
    void (*AIBinder_decStrong)(AIBinder *binder);
    binder_status_t (*AIBinder_prepareTransaction)(
        AIBinder *binder, AParcel **in);
    binder_status_t (*AIBinder_transact)(
        AIBinder *binder, transaction_code_t code,
        AParcel **in, AParcel **out, binder_flags_t flags);
    binder_status_t (*AParcel_readStatusHeader)(
        const AParcel *parcel, AStatus **status);
    void (*AParcel_delete)(AParcel *parcel);
    binder_status_t (*AParcel_setDataPosition)(
        const AParcel *parcel, int32_t position);
    int32_t (*AParcel_getDataPosition)(const AParcel *parcel);
    binder_status_t (*AParcel_writeInt32)(AParcel *parcel, int32_t value);
    binder_status_t (*AParcel_writeStringArray)(
        AParcel *parcel, const void *arrayData, int32_t length,
        AParcel_stringArrayElementGetter getter);
    binder_status_t (*AParcel_writeString)(
        AParcel *parcel, const char *string, int32_t length);
    bool (*AStatus_isOk)(const AStatus *status);
    void (*AStatus_delete)(AStatus *status);
    binder_exception_t (*AStatus_getExceptionCode)(const AStatus *status);
    int32_t (*AStatus_getServiceSpecificError)(const AStatus *status);
    const char *(*AStatus_getMessage)(const AStatus *status);
    binder_status_t (*AStatus_getStatus)(const AStatus *status);
    AIBinder *(*AServiceManager_getService)(const char *instance);
    AIBinder *(*AServiceManager_checkService)(const char *instance);
};

struct string_vec {
    char **items;
    int32_t count;
};

static void print_usage(FILE *out, const char *prog)
{
    fprintf(out,
            "Usage:\n"
            "  %s dns-set <netId> <servers_csv> [domains_csv]\n"
            "  %s resolve <hostname>\n"
            "  %s --help | -h\n",
            prog, prog, prog);
}

static void free_string_vec(struct string_vec *vec)
{
    if (!vec || !vec->items)
        return;
    for (int32_t i = 0; i < vec->count; i++)
        free(vec->items[i]);
    free(vec->items);
    vec->items = NULL;
    vec->count = 0;
}

static bool is_valid_ip_literal(const char *s)
{
    struct in_addr v4;
    struct in6_addr v6;

    if (!s || !*s)
        return false;
    if (inet_pton(AF_INET, s, &v4) == 1)
        return true;
    if (inet_pton(AF_INET6, s, &v6) == 1)
        return true;
    return false;
}

static bool is_valid_domain_token(const char *s)
{
    size_t len;

    if (!s || !*s)
        return false;
    len = strlen(s);
    if (len > 253)
        return false;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c <= 0x20 || c >= 0x7f)
            return false;
    }
    return true;
}

static bool parse_csv(const char *csv, bool require_nonempty,
                      bool (*validator)(const char *),
                      struct string_vec *out)
{
    const char *p;
    int32_t count = 0;
    int32_t cap = 0;
    char **items = NULL;

    out->items = NULL;
    out->count = 0;

    if (!csv || !*csv)
        return !require_nonempty;

    p = csv;
    for (;;) {
        const char *comma = strchr(p, ',');
        size_t len = comma ? (size_t)(comma - p) : strlen(p);
        char *tok;
        char **tmp;

        if (len == 0 || len > 253) {
            free_string_vec(out);
            return false;
        }
        tok = malloc(len + 1);
        if (!tok) {
            free_string_vec(out);
            return false;
        }
        memcpy(tok, p, len);
        tok[len] = '\0';

        if (!validator(tok)) {
            free(tok);
            free_string_vec(out);
            return false;
        }

        if (count >= GCM_MAX_CSV_ITEMS) {
            free(tok);
            free_string_vec(out);
            return false;
        }
        if (count == cap) {
            int32_t next_cap = cap ? cap * 2 : 8;
            if (next_cap > GCM_MAX_CSV_ITEMS)
                next_cap = GCM_MAX_CSV_ITEMS;
            tmp = realloc(items, (size_t)next_cap * sizeof(*items));
            if (!tmp) {
                free(tok);
                free_string_vec(out);
                return false;
            }
            items = tmp;
            cap = next_cap;
            out->items = items;
        }
        items[count++] = tok;
        out->count = count;

        if (!comma)
            break;
        p = comma + 1;
    }
    return count > 0;
}

static bool parse_netid(const char *s, int32_t *out_netid)
{
    unsigned long val;
    char *end = NULL;

    if (!s || s[0] < '1' || s[0] > '9')
        return false;
    for (size_t i = 0; s[i]; i++) {
        if (s[i] < '0' || s[i] > '9')
            return false;
    }
    errno = 0;
    val = strtoul(s, &end, 10);
    if (errno != 0 || !end || *end != '\0' || val < 100 || val > 65535)
        return false;
    *out_netid = (int32_t)val;
    return true;
}

static const char *string_array_getter(const void *array_data, size_t index,
                                       int32_t *out_length)
{
    const char *const *arr = (const char *const *)array_data;

    if (!arr || !arr[index]) {
        *out_length = -1;
        return NULL;
    }
    *out_length = (int32_t)strlen(arr[index]);
    return arr[index];
}

static void *proxy_on_create(void *args)
{
    (void)args;
    fprintf(stderr, "Error: unexpected onCreate on proxy binder\n");
    return NULL;
}

static void proxy_on_destroy(void *user_data)
{
    (void)user_data;
}

static binder_status_t proxy_on_transact(
    AIBinder *binder, transaction_code_t code,
    const AParcel *in, AParcel *out)
{
    (void)binder;
    (void)code;
    (void)in;
    (void)out;
    return -ENOSYS;
}

static bool load_binder_symbol(void *handle, const char *name, void **out_fn)
{
    void *sym;

    dlerror();
    sym = dlsym(handle, name);
    if (!sym) {
        const char *err = dlerror();
        fprintf(stderr, "Error: missing %s in libbinder_ndk.so%s%s\n",
                name, err ? ": " : "", err ? err : "");
        return false;
    }
    *out_fn = sym;
    return true;
}

static bool load_binder_api(struct binder_ndk_api *api)
{
    memset(api, 0, sizeof(*api));
    api->handle = dlopen("libbinder_ndk.so", RTLD_NOW | RTLD_LOCAL);
    if (!api->handle) {
        const char *err = dlerror();
        fprintf(stderr, "Error: unable to load libbinder_ndk.so: %s\n",
                err ? err : "unknown error");
        return false;
    }

#define LOAD_REQ(field)                                                 \
    do {                                                                \
        void *fn_ptr = NULL;                                            \
        if (!load_binder_symbol(api->handle, #field, &fn_ptr)) {        \
            dlclose(api->handle);                                       \
            api->handle = NULL;                                         \
            return false;                                               \
        }                                                               \
        memcpy(&api->field, &fn_ptr, sizeof(fn_ptr));                   \
    } while (0)

#define LOAD_OPT(field)                                                 \
    do {                                                                \
        void *fn_ptr = dlsym(api->handle, #field);                      \
        if (fn_ptr)                                                     \
            memcpy(&api->field, &fn_ptr, sizeof(fn_ptr));               \
    } while (0)

    LOAD_REQ(AIBinder_Class_define);
    LOAD_REQ(AIBinder_associateClass);
    LOAD_REQ(AIBinder_decStrong);
    LOAD_REQ(AIBinder_prepareTransaction);
    LOAD_REQ(AIBinder_transact);
    LOAD_REQ(AParcel_readStatusHeader);
    LOAD_REQ(AParcel_delete);
    LOAD_REQ(AParcel_setDataPosition);
    LOAD_REQ(AParcel_getDataPosition);
    LOAD_REQ(AParcel_writeInt32);
    LOAD_REQ(AParcel_writeStringArray);
    LOAD_REQ(AParcel_writeString);
    LOAD_REQ(AStatus_isOk);
    LOAD_REQ(AStatus_delete);
    LOAD_REQ(AStatus_getExceptionCode);
    LOAD_REQ(AStatus_getServiceSpecificError);
    LOAD_REQ(AStatus_getMessage);
    LOAD_REQ(AStatus_getStatus);

    LOAD_OPT(AServiceManager_getService);
    LOAD_OPT(AServiceManager_checkService);

#undef LOAD_REQ
#undef LOAD_OPT

    if (!api->AServiceManager_checkService &&
        !api->AServiceManager_getService) {
        fprintf(stderr,
                "Error: no AServiceManager_* lookup symbol in "
                "libbinder_ndk.so\n");
        dlclose(api->handle);
        api->handle = NULL;
        return false;
    }
    return true;
}

static void unload_binder_api(struct binder_ndk_api *api)
{
    if (api->handle) {
        dlclose(api->handle);
        api->handle = NULL;
    }
}

static AIBinder *get_dnsresolver_binder(const struct binder_ndk_api *api)
{
    AIBinder *binder = NULL;
    AIBinder_Class *clazz;

    if (api->AServiceManager_checkService)
        binder = api->AServiceManager_checkService("dnsresolver");
    if (!binder && api->AServiceManager_getService)
        binder = api->AServiceManager_getService("dnsresolver");

    if (!binder) {
        fprintf(stderr,
                "Error: failed to obtain 'dnsresolver' binder service\n");
        return NULL;
    }

    clazz = api->AIBinder_Class_define(
        "android.net.IDnsResolver",
        proxy_on_create, proxy_on_destroy, proxy_on_transact);
    if (!clazz) {
        fprintf(stderr,
                "Error: AIBinder_Class_define(android.net.IDnsResolver) "
                "failed\n");
        api->AIBinder_decStrong(binder);
        return NULL;
    }

    if (!api->AIBinder_associateClass(binder, clazz)) {
        fprintf(stderr,
                "Error: AIBinder_associateClass(android.net.IDnsResolver) "
                "failed\n");
        api->AIBinder_decStrong(binder);
        return NULL;
    }
    return binder;
}

static int check_binder_status(const struct binder_ndk_api *api,
                               const AStatus *status_out,
                               const char *op_name,
                               bool allow_eexist)
{
    binder_exception_t exc;

    if (!status_out)
        return 1;

    if (api->AStatus_isOk(status_out))
        return 0;

    exc = api->AStatus_getExceptionCode(status_out);
    if (exc == GCM_EX_TRANSACTION_FAILED) {
        binder_status_t st = api->AStatus_getStatus(status_out);
        if (allow_eexist && st == GCM_STATUS_ALREADY_EXISTS)
            return 0;
        fprintf(stderr, "Error: %s transaction failed: status=%d\n",
                op_name, st);
        return 1;
    }

    if (exc == GCM_EX_SERVICE_SPECIFIC) {
        int32_t sse = api->AStatus_getServiceSpecificError(status_out);
        const char *msg = api->AStatus_getMessage(status_out);
        if (allow_eexist && (sse == EEXIST || sse == -EEXIST))
            return 0;
        fprintf(stderr,
                "Error: %s service-specific error=%d%s%s\n",
                op_name, sse, msg ? ": " : "", msg ? msg : "");
        return 1;
    }

    {
        const char *msg = api->AStatus_getMessage(status_out);
        fprintf(stderr, "Error: %s binder exception=%d%s%s\n",
                op_name, exc, msg ? ": " : "", msg ? msg : "");
    }
    return 1;
}

static int create_network_cache(const struct binder_ndk_api *api,
                                AIBinder *binder, int32_t netid)
{
    AParcel *parcel_in = NULL;
    AParcel *parcel_out = NULL;
    AStatus *status_out = NULL;
    binder_status_t st;
    int rc = 1;

    st = api->AIBinder_prepareTransaction(binder, &parcel_in);
    if (st != GCM_STATUS_OK) {
        fprintf(stderr,
                "Error: createNetworkCache prepareTransaction failed: %d\n",
                st);
        return 1;
    }

    st = api->AParcel_writeInt32(parcel_in, netid);
    if (st != GCM_STATUS_OK) {
        fprintf(stderr,
                "Error: createNetworkCache writeInt32 failed: %d\n", st);
        goto out;
    }

    st = api->AIBinder_transact(
        binder, GCM_TX_CREATE_NETWORK_CACHE, &parcel_in, &parcel_out, 0);
    parcel_in = NULL;
    if (st != GCM_STATUS_OK) {
        fprintf(stderr,
                "Error: createNetworkCache transact failed: %d\n", st);
        goto out;
    }

    st = api->AParcel_readStatusHeader(parcel_out, &status_out);
    if (st != GCM_STATUS_OK) {
        fprintf(stderr,
                "Error: createNetworkCache readStatusHeader failed: %d\n", st);
        goto out;
    }

    rc = check_binder_status(api, status_out, "createNetworkCache", true);

out:
    if (status_out)
        api->AStatus_delete(status_out);
    if (parcel_out)
        api->AParcel_delete(parcel_out);
    if (parcel_in)
        api->AParcel_delete(parcel_in);
    return rc;
}

static int set_resolver_configuration(const struct binder_ndk_api *api,
                                      AIBinder *binder,
                                      int32_t netid,
                                      const struct string_vec *servers,
                                      const struct string_vec *domains)
{
    static const char *const empty_str_arr[] = {""};
    const void *domains_ptr;
    AParcel *parcel_in = NULL;
    AParcel *parcel_out = NULL;
    AStatus *status_out = NULL;
    binder_status_t st;
    int32_t start_pos;
    int32_t end_pos;
    int rc = 1;

    st = api->AIBinder_prepareTransaction(binder, &parcel_in);
    if (st != GCM_STATUS_OK) {
        fprintf(stderr,
                "Error: setResolverConfiguration prepareTransaction failed: "
                "%d\n", st);
        return 1;
    }

    /* ResolverParamsParcel: non-null parcelable marker (1). */
    if (api->AParcel_writeInt32(parcel_in, 1) != GCM_STATUS_OK)
        goto write_err;

    /* Reserve parcelable size header; back-patched after payload. */
    start_pos = api->AParcel_getDataPosition(parcel_in);
    if (start_pos < 0)
        goto write_err;
    if (api->AParcel_writeInt32(parcel_in, 0) != GCM_STATUS_OK)
        goto write_err;

    /* Seven int32 fields: netId + 6 resolver sampling/timeout params. */
    if (api->AParcel_writeInt32(parcel_in, netid) != GCM_STATUS_OK ||
        api->AParcel_writeInt32(
            parcel_in, GCM_DNS_SAMPLE_VALIDITY_SEC) != GCM_STATUS_OK ||
        api->AParcel_writeInt32(
            parcel_in, GCM_DNS_SUCCESS_THRESHOLD) != GCM_STATUS_OK ||
        api->AParcel_writeInt32(
            parcel_in, GCM_DNS_MIN_SAMPLES) != GCM_STATUS_OK ||
        api->AParcel_writeInt32(
            parcel_in, GCM_DNS_MAX_SAMPLES) != GCM_STATUS_OK ||
        api->AParcel_writeInt32(
            parcel_in, GCM_DNS_BASE_TIMEOUT_MSEC) != GCM_STATUS_OK ||
        api->AParcel_writeInt32(
            parcel_in, GCM_DNS_RETRY_COUNT) != GCM_STATUS_OK)
        goto write_err;

    /* String[] servers: upstream DNS server addresses. */
    if (api->AParcel_writeStringArray(
            parcel_in, servers->items, servers->count,
            string_array_getter) != GCM_STATUS_OK)
        goto write_err;

    /* String[] domains: DNS search domains (empty array if none). */
    domains_ptr = domains->count > 0
        ? (const void *)domains->items
        : (const void *)empty_str_arr;

    if (api->AParcel_writeStringArray(
            parcel_in, domains_ptr, domains->count,
            string_array_getter) != GCM_STATUS_OK)
        goto write_err;

    /* Empty TLS fields: tlsName, tlsServers, tlsFingerprints. */
    if (api->AParcel_writeString(parcel_in, "", 0) != GCM_STATUS_OK)
        goto write_err;

    if (api->AParcel_writeStringArray(
            parcel_in, empty_str_arr, 0, string_array_getter) != GCM_STATUS_OK)
        goto write_err;

    if (api->AParcel_writeStringArray(
            parcel_in, empty_str_arr, 0, string_array_getter) != GCM_STATUS_OK)
        goto write_err;

    /* Back-patch total parcelable byte length at start_pos. */
    end_pos = api->AParcel_getDataPosition(parcel_in);
    if (end_pos < start_pos)
        goto write_err;
    if (api->AParcel_setDataPosition(parcel_in, start_pos) != GCM_STATUS_OK ||
        api->AParcel_writeInt32(
            parcel_in, end_pos - start_pos) != GCM_STATUS_OK ||
        api->AParcel_setDataPosition(parcel_in, end_pos) != GCM_STATUS_OK)
        goto write_err;

    st = api->AIBinder_transact(
        binder, GCM_TX_SET_RESOLVER_CONFIGURATION,
        &parcel_in, &parcel_out, 0);
    parcel_in = NULL;
    if (st != GCM_STATUS_OK) {
        fprintf(stderr,
                "Error: setResolverConfiguration transact failed: %d\n", st);
        goto out;
    }

    st = api->AParcel_readStatusHeader(parcel_out, &status_out);
    if (st != GCM_STATUS_OK) {
        fprintf(stderr,
                "Error: setResolverConfiguration readStatusHeader failed: "
                "%d\n", st);
        goto out;
    }

    rc = check_binder_status(
        api, status_out, "setResolverConfiguration", false);
    goto out;

write_err:
    fprintf(stderr,
            "Error: failed to marshal ResolverParamsParcel\n");

out:
    if (status_out)
        api->AStatus_delete(status_out);
    if (parcel_out)
        api->AParcel_delete(parcel_out);
    if (parcel_in)
        api->AParcel_delete(parcel_in);
    return rc;
}

static int cmd_dns_set(int argc, char **argv)
{
    int32_t netid = 0;
    struct string_vec servers = { NULL, 0 };
    struct string_vec domains = { NULL, 0 };
    struct binder_ndk_api api;
    AIBinder *binder = NULL;
    int rc = 1;

    if (argc < 4 || argc > 5) {
        fprintf(stderr,
                "Error: dns-set requires <netId> <servers_csv> "
                "[domains_csv]\n");
        return 1;
    }

    if (!parse_netid(argv[2], &netid)) {
        fprintf(stderr,
                "Error: invalid netId '%s' (expected 100..65535)\n", argv[2]);
        return 1;
    }

    if (!parse_csv(argv[3], true, is_valid_ip_literal, &servers)) {
        fprintf(stderr, "Error: invalid DNS server list '%s'\n", argv[3]);
        return 1;
    }

    if (argc == 5 &&
        !parse_csv(argv[4], false, is_valid_domain_token, &domains)) {
        fprintf(stderr, "Error: invalid search domains '%s'\n", argv[4]);
        free_string_vec(&servers);
        return 1;
    }

    if (!load_binder_api(&api)) {
        free_string_vec(&servers);
        free_string_vec(&domains);
        return 1;
    }

    binder = get_dnsresolver_binder(&api);
    if (!binder)
        goto out;

    if (create_network_cache(&api, binder, netid) != 0)
        goto out;

    if (set_resolver_configuration(&api, binder, netid,
                                   &servers, &domains) != 0)
        goto out;

    rc = 0;

out:
    if (binder)
        api.AIBinder_decStrong(binder);
    unload_binder_api(&api);
    free_string_vec(&servers);
    free_string_vec(&domains);
    return rc;
}

static bool is_valid_hostname(const char *host)
{
    size_t len;
    size_t label_len = 0;

    if (!host || !*host)
        return false;
    len = strlen(host);
    if (len > 253)
        return false;
    if (host[0] == '.' || host[0] == '-')
        return false;

    for (size_t i = 0; i < len; i++) {
        char c = host[i];
        bool is_alnum = ((c >= 'a' && c <= 'z') ||
                         (c >= 'A' && c <= 'Z') ||
                         (c >= '0' && c <= '9'));
        if (c == '.') {
            if (label_len == 0 || host[i - 1] == '-')
                return false;
            label_len = 0;
            continue;
        }
        if (is_alnum || c == '-') {
            if (label_len == 0 && c == '-')
                return false;
            if (label_len >= 63)
                return false;
            label_len++;
            continue;
        }
        return false;
    }
    if (host[len - 1] == '-' || host[len - 1] == '.')
        return false;
    return true;
}

static int cmd_resolve(int argc, char **argv)
{
    struct addrinfo hints;
    struct addrinfo *res = NULL;
    struct in_addr *seen = NULL;
    size_t seen_count = 0;
    size_t seen_cap = 0;
    int gai_rc;

    if (argc != 3) {
        fprintf(stderr, "Error: resolve requires <hostname>\n");
        return 1;
    }

    if (!is_valid_hostname(argv[2])) {
        fprintf(stderr, "Error: invalid hostname '%s'\n", argv[2]);
        return 1;
    }

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;

    gai_rc = getaddrinfo(argv[2], NULL, &hints, &res);
    if (gai_rc != 0) {
        fprintf(stderr, "Error: getaddrinfo(%s): %s\n",
                argv[2], gai_strerror(gai_rc));
        return 1;
    }

    for (struct addrinfo *it = res; it != NULL; it = it->ai_next) {
        const struct sockaddr_in *sin;
        bool dup = false;
        char buf[INET_ADDRSTRLEN];

        if (it->ai_family != AF_INET ||
            it->ai_addrlen < (socklen_t)sizeof(struct sockaddr_in) ||
            !it->ai_addr)
            continue;

        sin = (const struct sockaddr_in *)it->ai_addr;
        for (size_t i = 0; i < seen_count; i++) {
            if (seen[i].s_addr == sin->sin_addr.s_addr) {
                dup = true;
                break;
            }
        }
        if (dup)
            continue;

        if (seen_count == seen_cap) {
            size_t next_cap = seen_cap ? seen_cap * 2 : 8;
            struct in_addr *tmp = realloc(seen, next_cap * sizeof(*seen));
            if (!tmp) {
                free(seen);
                freeaddrinfo(res);
                fprintf(stderr, "Error: out of memory\n");
                return 1;
            }
            seen = tmp;
            seen_cap = next_cap;
        }
        seen[seen_count++] = sin->sin_addr;

        if (!inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf))) {
            free(seen);
            freeaddrinfo(res);
            fprintf(stderr, "Error: inet_ntop failed\n");
            return 1;
        }
        printf("%s\n", buf);
    }

    free(seen);
    freeaddrinfo(res);

    if (seen_count == 0) {
        fprintf(stderr, "Error: no IPv4 addresses resolved for '%s'\n",
                argv[2]);
        return 1;
    }
    return 0;
}

#ifndef GCM_ANDROID_HELPER_TEST
int main(int argc, char **argv)
{
    const char *prog =
        (argc > 0 && argv && argv[0]) ? argv[0] : "gcm-android-helper";

    if (argc < 2) {
        print_usage(stderr, prog);
        return 1;
    }

    if (strcmp(argv[1], "--help") == 0 ||
        strcmp(argv[1], "-h") == 0 ||
        strcmp(argv[1], "help") == 0) {
        print_usage(stdout, prog);
        return 0;
    }

    if (strcmp(argv[1], "dns-set") == 0)
        return cmd_dns_set(argc, argv);

    if (strcmp(argv[1], "resolve") == 0)
        return cmd_resolve(argc, argv);

    fprintf(stderr, "Error: unknown subcommand '%s'\n", argv[1]);
    print_usage(stderr, prog);
    return 1;
}
#endif
