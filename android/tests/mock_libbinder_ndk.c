/* SPDX-License-Identifier: MIT */
#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

struct AIBinder {
    int refcount;
};

struct AIBinder_Class {
    int dummy;
};

struct AParcel {
    int32_t pos;
    int32_t size;
    transaction_code_t tx_code;
};

struct AStatus {
    bool is_ok;
    binder_exception_t exc;
    int32_t sse;
    binder_status_t st;
    const char *msg;
};

static struct AIBinder_Class g_class = { 1 };

static const char *mock_mode(void)
{
    const char *m = getenv("GCM_MOCK_BINDER_MODE");
    return m ? m : "ok";
}

AIBinder *AServiceManager_checkService(const char *instance)
{
    AIBinder *b;

    if (!instance || strcmp(instance, "dnsresolver") != 0)
        return NULL;
    if (strcmp(mock_mode(), "no_service") == 0)
        return NULL;
    b = calloc(1, sizeof(*b));
    if (b)
        b->refcount = 1;
    return b;
}

AIBinder *AServiceManager_getService(const char *instance)
{
    return AServiceManager_checkService(instance);
}

AIBinder_Class *AIBinder_Class_define(
    const char *interfaceDescriptor,
    AIBinder_Class_onCreate onCreate,
    AIBinder_Class_onDestroy onDestroy,
    AIBinder_Class_onTransact onTransact)
{
    (void)onCreate;
    (void)onDestroy;
    (void)onTransact;
    if (!interfaceDescriptor ||
        strcmp(interfaceDescriptor, "android.net.IDnsResolver") != 0)
        return NULL;
    return &g_class;
}

bool AIBinder_associateClass(AIBinder *binder, const AIBinder_Class *clazz)
{
    return binder != NULL && clazz == &g_class;
}

void AIBinder_decStrong(AIBinder *binder)
{
    if (!binder)
        return;
    binder->refcount--;
    if (binder->refcount <= 0)
        free(binder);
}

binder_status_t AIBinder_prepareTransaction(AIBinder *binder, AParcel **in)
{
    AParcel *p;

    if (!binder || !in)
        return -EINVAL;
    p = calloc(1, sizeof(*p));
    if (!p)
        return -ENOMEM;
    *in = p;
    return 0;
}

binder_status_t AIBinder_transact(
    AIBinder *binder, transaction_code_t code,
    AParcel **in, AParcel **out, binder_flags_t flags)
{
    const char *log_path;
    AParcel *reply;

    (void)flags;
    if (!binder || !in || !*in || !out)
        return -EINVAL;

    log_path = getenv("GCM_MOCK_BINDER_LOG");
    if (log_path && *log_path) {
        FILE *fp = fopen(log_path, "a");
        if (fp) {
            fprintf(fp, "TX %u %d\n", code, (*in)->size);
            fclose(fp);
        }
    }

    free(*in);
    *in = NULL;

    if (strcmp(mock_mode(), "tx_fail") == 0) {
        *out = NULL;
        return -EPIPE;
    }

    reply = calloc(1, sizeof(*reply));
    if (!reply)
        return -ENOMEM;
    reply->tx_code = code;
    *out = reply;
    return 0;
}

binder_status_t AParcel_readStatusHeader(
    const AParcel *parcel, AStatus **status)
{
    AStatus *st;
    const char *mode = mock_mode();

    if (!parcel || !status)
        return -EINVAL;
    st = calloc(1, sizeof(*st));
    if (!st)
        return -ENOMEM;
    st->is_ok = true;

    if (parcel->tx_code == 8u) {
        if (strcmp(mode, "eexist_tx") == 0) {
            st->is_ok = false;
            st->exc = -129;
            st->st = -EEXIST;
        } else if (strcmp(mode, "eexist_sse") == 0) {
            st->is_ok = false;
            st->exc = -8;
            st->sse = EEXIST;
            st->msg = "cache exists";
        } else if (strcmp(mode, "create_fail") == 0) {
            st->is_ok = false;
            st->exc = -8;
            st->sse = EACCES;
            st->msg = "permission denied";
        }
    } else if (parcel->tx_code == 3u) {
        if (strcmp(mode, "set_fail") == 0) {
            st->is_ok = false;
            st->exc = -8;
            st->sse = EINVAL;
            st->msg = "invalid params";
        }
    }

    *status = st;
    return 0;
}

void AParcel_delete(AParcel *parcel)
{
    free(parcel);
}

binder_status_t AParcel_setDataPosition(
    const AParcel *parcel, int32_t position)
{
    AParcel *p = (AParcel *)parcel;

    if (!p || position < 0)
        return -EINVAL;
    p->pos = position;
    if (p->pos > p->size)
        p->size = p->pos;
    return 0;
}

int32_t AParcel_getDataPosition(const AParcel *parcel)
{
    return parcel ? parcel->pos : -1;
}

binder_status_t AParcel_writeInt32(AParcel *parcel, int32_t value)
{
    (void)value;
    if (!parcel)
        return -EINVAL;
    parcel->pos += 4;
    if (parcel->pos > parcel->size)
        parcel->size = parcel->pos;
    return 0;
}

binder_status_t AParcel_writeString(
    AParcel *parcel, const char *string, int32_t length)
{
    (void)string;
    if (!parcel || length < -1)
        return -EINVAL;
    parcel->pos += 4 + (length > 0 ? length : 0);
    if (parcel->pos > parcel->size)
        parcel->size = parcel->pos;
    return 0;
}

binder_status_t AParcel_writeStringArray(
    AParcel *parcel, const void *arrayData, int32_t length,
    AParcel_stringArrayElementGetter getter)
{
    if (!parcel || length < 0 || (length > 0 && (!arrayData || !getter)))
        return -EINVAL;
    parcel->pos += 4;
    for (int32_t i = 0; i < length; i++) {
        int32_t slen = 0;
        const char *s = getter(arrayData, (size_t)i, &slen);
        if (!s || slen < 0)
            return -EINVAL;
        parcel->pos += 4 + slen;
    }
    if (parcel->pos > parcel->size)
        parcel->size = parcel->pos;
    return 0;
}

bool AStatus_isOk(const AStatus *status)
{
    return status ? status->is_ok : false;
}

void AStatus_delete(AStatus *status)
{
    free(status);
}

binder_exception_t AStatus_getExceptionCode(const AStatus *status)
{
    return status ? status->exc : 0;
}

int32_t AStatus_getServiceSpecificError(const AStatus *status)
{
    return status ? status->sse : 0;
}

const char *AStatus_getMessage(const AStatus *status)
{
    return status ? status->msg : NULL;
}

binder_status_t AStatus_getStatus(const AStatus *status)
{
    return status ? status->st : 0;
}
