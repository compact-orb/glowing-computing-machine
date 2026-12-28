/* SPDX-License-Identifier: MIT */
#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <dlfcn.h>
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
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/xattr.h>
#include <unistd.h>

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
            "  %s termux-install <src_path> <termux_usr_dir>\n"
            "  %s termux-uninstall <termux_usr_dir>\n"
            "  %s --help | -h\n",
            prog, prog, prog, prog, prog);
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

static bool split_abs_path(const char *path, struct string_vec *out)
{
    const char *p;
    int32_t count = 0;
    int32_t cap = 0;
    char **items = NULL;

    out->items = NULL;
    out->count = 0;

    if (!path || path[0] != '/')
        return false;

    p = path;
    while (*p) {
        const char *slash;
        size_t len;
        char *comp;
        char **tmp;

        while (*p == '/')
            p++;
        if (!*p)
            break;

        slash = strchr(p, '/');
        len = slash ? (size_t)(slash - p) : strlen(p);
        if (len == 0 || len > 255) {
            free_string_vec(out);
            return false;
        }
        if ((len == 1 && p[0] == '.') ||
            (len == 2 && p[0] == '.' && p[1] == '.')) {
            free_string_vec(out);
            return false;
        }

        comp = malloc(len + 1);
        if (!comp) {
            free_string_vec(out);
            return false;
        }
        memcpy(comp, p, len);
        comp[len] = '\0';

        if (count == cap) {
            int32_t next_cap = cap ? cap * 2 : 8;
            if (next_cap > 256) {
                free(comp);
                free_string_vec(out);
                return false;
            }
            tmp = realloc(items, (size_t)next_cap * sizeof(*items));
            if (!tmp) {
                free(comp);
                free_string_vec(out);
                return false;
            }
            items = tmp;
            cap = next_cap;
            out->items = items;
        }
        items[count++] = comp;
        out->count = count;

        if (!slash)
            break;
        p = slash + 1;
    }

    if (count < 2) {
        free_string_vec(out);
        return false;
    }
    return true;
}

/*
 * Walks every component from '/' to '<termux_usr_dir>/bin' using
 * O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC and verifies that the
 * final three directories (<files_parent>, <usr>, bin) share the same
 * non-root owner UID and GID.
 *
 * Returns:
 *   0  on success (*out_bin_fd and *out_bin_st populated)
 *   1  when any directory component does not exist (ENOENT)
 *  -1  on error (symlink/ELOOP, UID 0, owner mismatch, invalid path, etc.)
 */
static int open_termux_bin_dir(const char *termux_usr_dir,
                               int *out_bin_fd,
                               struct stat *out_bin_st)
{
    struct string_vec comps = { NULL, 0 };
    int cur_fd = -1;
    bool owner_set = false;
    uid_t owner_uid = 0;
    gid_t owner_gid = 0;
    struct stat last_st;
    int rc = -1;

    *out_bin_fd = -1;
    memset(&last_st, 0, sizeof(last_st));

    if (!split_abs_path(termux_usr_dir, &comps)) {
        fprintf(stderr, "Error: invalid Termux usr path '%s'\n",
                termux_usr_dir ? termux_usr_dir : "");
        return -1;
    }

    cur_fd = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (cur_fd < 0) {
        fprintf(stderr, "Error: open('/'): %s\n", strerror(errno));
        goto out;
    }

    for (int32_t i = 0; i <= comps.count; i++) {
        const char *name = (i < comps.count) ? comps.items[i] : "bin";
        int next_fd;
        struct stat st;

        next_fd = openat(cur_fd, name,
                         O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (next_fd < 0) {
            int err = errno;
            if (err == ENOENT) {
                rc = 1;
                goto out;
            }
            fprintf(stderr, "Error: refusing path component '%s': %s\n",
                    name, strerror(err));
            rc = -1;
            goto out;
        }
        close(cur_fd);
        cur_fd = next_fd;

        if (fstat(cur_fd, &st) != 0 || !S_ISDIR(st.st_mode)) {
            fprintf(stderr, "Error: fstat('%s') failed or not a directory\n",
                    name);
            rc = -1;
            goto out;
        }

        /*
         * Verify the last three components: <files_parent> (comps.count - 2),
         * <usr> (comps.count - 1), and bin (comps.count).
         */
        if (i >= comps.count - 2) {
            if (st.st_uid == 0) {
                fprintf(stderr,
                        "Error: refusing root-owned Termux directory '%s'\n",
                        name);
                rc = -1;
                goto out;
            }
            if (!owner_set) {
                owner_uid = st.st_uid;
                owner_gid = st.st_gid;
                owner_set = true;
            } else if (st.st_uid != owner_uid || st.st_gid != owner_gid) {
                fprintf(stderr,
                        "Error: mismatched ownership on Termux directory "
                        "'%s'\n", name);
                rc = -1;
                goto out;
            }
        }
        last_st = st;
    }

    *out_bin_fd = cur_fd;
    *out_bin_st = last_st;
    cur_fd = -1;
    rc = 0;

out:
    if (cur_fd >= 0)
        close(cur_fd);
    free_string_vec(&comps);
    return rc;
}

static bool write_all_fd(int fd, const unsigned char *buf, size_t len)
{
    size_t off = 0;

    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return false;
        }
        if (n == 0)
            return false;
        off += (size_t)n;
    }
    return true;
}

static int copy_selinux_xattr(int src_fd, int dst_fd)
{
    char xbuf[4096];
    ssize_t xlen;

    xlen = fgetxattr(src_fd, "security.selinux", xbuf, sizeof(xbuf));
    if (xlen < 0) {
        if (errno == ENOTSUP || errno == EOPNOTSUPP || errno == ENODATA)
            return 0;
        fprintf(stderr, "Error: fgetxattr(security.selinux): %s\n",
                strerror(errno));
        return -1;
    }
    if (xlen == 0)
        return 0;

    if (fsetxattr(dst_fd, "security.selinux", xbuf, (size_t)xlen, 0) != 0) {
        if (errno == ENOTSUP || errno == EOPNOTSUPP || errno == ENODATA)
            return 0;
        /* Ignore EPERM only for unprivileged host tests; root fails closed. */
        if (errno == EPERM && geteuid() != 0)
            return 0;
        fprintf(stderr, "Error: fsetxattr(security.selinux): %s\n",
                strerror(errno));
        return -1;
    }
    return 0;
}

static int cmd_termux_install(int argc, char **argv)
{
    const char *src_path;
    const char *termux_usr;
    int src_fd = -1;
    int bin_fd = -1;
    int tmp_fd = -1;
    struct stat src_st;
    struct stat bin_st;
    struct stat dst_st;
    char tmp_name[64];
    bool tmp_created = false;
    unsigned char buf[8192];
    int open_rc;
    int rc = 1;

    if (argc != 4) {
        fprintf(stderr,
                "Error: termux-install requires <src_path> "
                "<termux_usr_dir>\n");
        return 1;
    }

    src_path = argv[2];
    termux_usr = argv[3];

    src_fd = open(src_path, O_RDONLY | O_CLOEXEC);
    if (src_fd < 0) {
        fprintf(stderr, "Error: open('%s'): %s\n", src_path, strerror(errno));
        return 1;
    }
    if (fstat(src_fd, &src_st) != 0 || !S_ISREG(src_st.st_mode)) {
        fprintf(stderr, "Error: source '%s' is not a regular file\n",
                src_path);
        goto out;
    }

    open_rc = open_termux_bin_dir(termux_usr, &bin_fd, &bin_st);
    if (open_rc > 0) {
        rc = 0;
        goto out;
    }
    if (open_rc < 0)
        goto out;

    if (fstatat(bin_fd, "gcm", &dst_st, AT_SYMLINK_NOFOLLOW) == 0) {
        if (S_ISDIR(dst_st.st_mode)) {
            fprintf(stderr, "Error: destination 'gcm' is a directory\n");
            goto out;
        }
    } else if (errno != ENOENT) {
        fprintf(stderr, "Error: fstatat('gcm'): %s\n", strerror(errno));
        goto out;
    }

    for (unsigned int attempt = 0; attempt < 64; attempt++) {
        int n = snprintf(tmp_name, sizeof(tmp_name), ".gcm.tmp.%ld.%u",
                         (long)getpid(), attempt);
        if (n <= 0 || (size_t)n >= sizeof(tmp_name))
            goto out;
        tmp_fd = openat(bin_fd, tmp_name,
                        O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                        0755);
        if (tmp_fd >= 0) {
            tmp_created = true;
            break;
        }
        if (errno != EEXIST) {
            fprintf(stderr, "Error: openat('%s'): %s\n",
                    tmp_name, strerror(errno));
            goto out;
        }
    }
    if (!tmp_created) {
        fprintf(stderr, "Error: failed to create unique temp file\n");
        goto out;
    }

    for (;;) {
        ssize_t nread = read(src_fd, buf, sizeof(buf));
        if (nread < 0) {
            if (errno == EINTR)
                continue;
            fprintf(stderr, "Error: read('%s'): %s\n",
                    src_path, strerror(errno));
            goto out;
        }
        if (nread == 0)
            break;
        if (!write_all_fd(tmp_fd, buf, (size_t)nread)) {
            fprintf(stderr, "Error: write('%s'): %s\n",
                    tmp_name, strerror(errno));
            goto out;
        }
    }

    if (fchmod(tmp_fd, 0755) != 0) {
        fprintf(stderr, "Error: fchmod('%s'): %s\n",
                tmp_name, strerror(errno));
        goto out;
    }

    if (fchown(tmp_fd, bin_st.st_uid, bin_st.st_gid) != 0) {
        /* Ignore EPERM only for unprivileged host tests; root fails closed. */
        if (errno != EPERM || geteuid() == 0) {
            fprintf(stderr, "Error: fchown('%s'): %s\n",
                    tmp_name, strerror(errno));
            goto out;
        }
    }

    if (copy_selinux_xattr(bin_fd, tmp_fd) != 0)
        goto out;

    if (close(tmp_fd) != 0) {
        tmp_fd = -1;
        fprintf(stderr, "Error: close('%s'): %s\n",
                tmp_name, strerror(errno));
        goto out;
    }
    tmp_fd = -1;

    if (fstatat(bin_fd, "gcm", &dst_st, AT_SYMLINK_NOFOLLOW) == 0) {
        if (S_ISDIR(dst_st.st_mode)) {
            fprintf(stderr, "Error: destination 'gcm' is a directory\n");
            goto out;
        }
    } else if (errno != ENOENT) {
        fprintf(stderr, "Error: fstatat('gcm'): %s\n", strerror(errno));
        goto out;
    }

    if (renameat(bin_fd, tmp_name, bin_fd, "gcm") != 0) {
        fprintf(stderr, "Error: renameat('%s', 'gcm'): %s\n",
                tmp_name, strerror(errno));
        goto out;
    }
    tmp_created = false;
    rc = 0;

out:
    if (tmp_fd >= 0)
        close(tmp_fd);
    if (tmp_created && bin_fd >= 0)
        unlinkat(bin_fd, tmp_name, 0);
    if (bin_fd >= 0)
        close(bin_fd);
    if (src_fd >= 0)
        close(src_fd);
    return rc;
}

static int cmd_termux_uninstall(int argc, char **argv)
{
    int bin_fd = -1;
    struct stat bin_st;
    int open_rc;

    if (argc != 3) {
        fprintf(stderr,
                "Error: termux-uninstall requires <termux_usr_dir>\n");
        return 1;
    }

    open_rc = open_termux_bin_dir(argv[2], &bin_fd, &bin_st);
    if (open_rc > 0)
        return 0;
    if (open_rc < 0)
        return 1;

    if (unlinkat(bin_fd, "gcm", 0) != 0 && errno != ENOENT) {
        fprintf(stderr, "Error: unlinkat('gcm'): %s\n", strerror(errno));
        close(bin_fd);
        return 1;
    }

    close(bin_fd);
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

    if (strcmp(argv[1], "termux-install") == 0)
        return cmd_termux_install(argc, argv);

    if (strcmp(argv[1], "termux-uninstall") == 0)
        return cmd_termux_uninstall(argc, argv);

    fprintf(stderr, "Error: unknown subcommand '%s'\n", argv[1]);
    print_usage(stderr, prog);
    return 1;
}
#endif
