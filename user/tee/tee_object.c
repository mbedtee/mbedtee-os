// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>
 * GlobalPlatform TEE Object/Storage APIs
 */

#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/syslimits.h>

#include <defs.h>
#include <syscall.h>
#include <dirent.h>
#include <utrace.h>
#include <pthread.h>

#include <tee_internal_api.h>

#include "tee_api_priv.h"

#define INVALID_STORAGEID(n)  ((n) != TEE_STORAGE_PRIVATE)
#define PERSISTENT_OBJ_PATH "/ts/"
#define PERSIST_OBJ_MAGIC	0x314A424Fu /* "OBJ1" */
#define PERSIST_OBJ_HDR_LEN	24
#define PERSIST_ATTR_LEN	16
#define PERSIST_OBJ_MAX_ATTRS	16

struct persist_obj_hdr {
	uint32_t magic;
	uint32_t object_type;
	uint32_t object_size;
	uint32_t max_object_size;
	uint32_t object_usage;
	uint32_t attr_nr;
};

/* 16 bytes on disk plus the payload offset computed while loading. */
struct persist_attr {
	uint32_t attribute_id;
	uint32_t length;
	uint32_t a;
	uint32_t b;
	off_t payload_off;
};

_Static_assert(sizeof(struct persist_obj_hdr) == PERSIST_OBJ_HDR_LEN,
	"persist object header size");
_Static_assert(PERSIST_ATTR_LEN == 16, "persist attribute record size");

static TEE_Result __TEE_CheckObjectID(const void *objectID, size_t len)
{
	const char *id = objectID;
	size_t i = 0;

	if (!objectID || len == 0)
		return TEE_ERROR_BAD_PARAMETERS;
	if ((len == 1 && id[0] == '.') ||
	    (len == 2 && id[0] == '.' && id[1] == '.'))
		return TEE_ERROR_BAD_PARAMETERS;

	for (i = 0; i < len; i++) {
		if (id[i] == '/' || id[i] == '\\' || id[i] == '\0' ||
			id[i] == ':' || id[i] == '*' || id[i] == '?' ||
			id[i] == '"' || id[i] == '<' || id[i] == '>' ||
			id[i] == '|')
			return TEE_ERROR_BAD_PARAMETERS;
	}

	return TEE_SUCCESS;
}

/* for persistent-object (storage) only */
static LIST_HEAD(storages);

static const uint32_t attr_secret_value_id[] = {
	TEE_ATTR_SECRET_VALUE
};

static const uint32_t attr_rsa_pub_id[2] = {
	TEE_ATTR_RSA_MODULUS, TEE_ATTR_RSA_PUBLIC_EXPONENT
};

static const uint32_t attr_rsa_keypair_id[8] = {
	TEE_ATTR_RSA_MODULUS, TEE_ATTR_RSA_PUBLIC_EXPONENT,
	TEE_ATTR_RSA_PRIVATE_EXPONENT, TEE_ATTR_RSA_PRIME1,
	TEE_ATTR_RSA_PRIME2, TEE_ATTR_RSA_EXPONENT1,
	TEE_ATTR_RSA_EXPONENT2, TEE_ATTR_RSA_COEFFICIENT
};

static const uint32_t attr_dsa_pub_id[4] = {
	TEE_ATTR_DSA_PRIME, TEE_ATTR_DSA_SUBPRIME,
	TEE_ATTR_DSA_BASE, TEE_ATTR_DSA_PUBLIC_VALUE
};

static const uint32_t attr_dsa_keypair_id[5] = {
	TEE_ATTR_DSA_PRIME, TEE_ATTR_DSA_SUBPRIME,
	TEE_ATTR_DSA_BASE, TEE_ATTR_DSA_PRIVATE_VALUE,
	TEE_ATTR_DSA_PUBLIC_VALUE
};

static const uint32_t attr_dh_keypair_id[6] = {
	TEE_ATTR_DH_PRIME, TEE_ATTR_DH_BASE,
	TEE_ATTR_DH_PUBLIC_VALUE, TEE_ATTR_DH_PRIVATE_VALUE,
	TEE_ATTR_DH_SUBPRIME, TEE_ATTR_DH_X_BITS
};

static const uint32_t attr_ecc_pub_id[3] = {
	TEE_ATTR_ECC_PUBLIC_VALUE_X, TEE_ATTR_ECC_PUBLIC_VALUE_Y,
	TEE_ATTR_ECC_CURVE
};

static const uint32_t attr_ecc_keypair_id[4] = {
	TEE_ATTR_ECC_PRIVATE_VALUE, TEE_ATTR_ECC_PUBLIC_VALUE_X,
	TEE_ATTR_ECC_PUBLIC_VALUE_Y, TEE_ATTR_ECC_CURVE
};

static const uint32_t attr_25519_pub_id[2] = {
	TEE_ATTR_ECC_PUBLIC_VALUE_X, TEE_ATTR_ECC_CURVE
};

static const uint32_t attr_25519_keypair_id[3] = {
	TEE_ATTR_ECC_PRIVATE_VALUE, TEE_ATTR_ECC_PUBLIC_VALUE_X,
	TEE_ATTR_ECC_CURVE
};

static const struct object_attr obj_attrs[] = {
	{TEE_TYPE_DATA,               0,   0,    1,  0, 0, attr_secret_value_id}, /* dummy */
	{TEE_TYPE_AES,                128, 256,  64, 1, 1, attr_secret_value_id},
	{TEE_TYPE_DES,                64,  64,   64, 1, 1, attr_secret_value_id},
	{TEE_TYPE_DES3,               128, 192,  64, 1, 1, attr_secret_value_id},
	{TEE_TYPE_GENERIC_SECRET,	  8,   8192, 8,  1, 1, attr_secret_value_id},
	{TEE_TYPE_RSA_PUBLIC_KEY,	  256, 8192, 1,  2, 2, attr_rsa_pub_id},
	{TEE_TYPE_RSA_KEYPAIR,		  256, 8192, 1,  8, 3, attr_rsa_keypair_id},
	{TEE_TYPE_DSA_PUBLIC_KEY,	  512, 3072, 64, 4, 4, attr_dsa_pub_id},
	{TEE_TYPE_DSA_KEYPAIR,		  512, 3072, 64, 5, 5, attr_dsa_keypair_id},
	{TEE_TYPE_DH_KEYPAIR,		  256, 8192, 8,  6, 4, attr_dh_keypair_id},
	{TEE_TYPE_ECDSA_PUBLIC_KEY,   160, 521,  1,  3, 3, attr_ecc_pub_id},
	{TEE_TYPE_ECDSA_KEYPAIR,	  160, 521,  1,  4, 4, attr_ecc_keypair_id},
	{TEE_TYPE_ECDH_PUBLIC_KEY,    160, 521,  1,  3, 3, attr_ecc_pub_id},
	{TEE_TYPE_ECDH_KEYPAIR,       160, 521,  1,  4, 4, attr_ecc_keypair_id},
	{TEE_TYPE_HMAC_MD5,           8,   512,  8,  1, 1, attr_secret_value_id},
	{TEE_TYPE_HMAC_SHA1,		  8,   512,  8,  1, 1, attr_secret_value_id},
	{TEE_TYPE_HMAC_SHA224,		  8,   512,  8,  1, 1, attr_secret_value_id},
	{TEE_TYPE_HMAC_SHA256,		  8,   1024, 8,  1, 1, attr_secret_value_id},
	{TEE_TYPE_HMAC_SHA384,		  8,   1024, 8,  1, 1, attr_secret_value_id},
	{TEE_TYPE_HMAC_SHA512,		  8,   1024, 8,  1, 1, attr_secret_value_id},
	{TEE_TYPE_SM2_DSA_PUBLIC_KEY, 256, 256,  1,  3, 2, attr_ecc_pub_id},
	{TEE_TYPE_SM2_DSA_KEYPAIR,	  256, 256,  1,  4, 3, attr_ecc_keypair_id},
	{TEE_TYPE_SM2_KEP_PUBLIC_KEY, 256, 256,  1,  3, 2, attr_ecc_pub_id},
	{TEE_TYPE_SM2_KEP_KEYPAIR,	  256, 256,  1,  4, 3, attr_ecc_keypair_id},
	{TEE_TYPE_SM2_PKE_PUBLIC_KEY, 256, 256,  1,  3, 2, attr_ecc_pub_id},
	{TEE_TYPE_SM2_PKE_KEYPAIR,	  256, 256,  1,  4, 3, attr_ecc_keypair_id},
	{TEE_TYPE_ED25519_PUBLIC_KEY,  256, 256,  1,  2, 1, attr_25519_pub_id},
	{TEE_TYPE_ED25519_KEYPAIR,    256, 256,  1,  3, 2, attr_25519_keypair_id},
	{TEE_TYPE_X25519_PUBLIC_KEY,   256, 256,  1,  2, 1, attr_25519_pub_id},
	{TEE_TYPE_X25519_KEYPAIR,     256, 256,  1,  3, 2, attr_25519_keypair_id},
	{TEE_TYPE_ED448_PUBLIC_KEY,   456, 456,  1,  2, 1, attr_25519_pub_id},
	{TEE_TYPE_ED448_KEYPAIR,      456, 456,  1,  3, 2, attr_25519_keypair_id},
	{TEE_TYPE_X448_PUBLIC_KEY,    448, 448,  1,  2, 1, attr_25519_pub_id},
	{TEE_TYPE_X448_KEYPAIR,       448, 448,  1,  3, 2, attr_25519_keypair_id},
	{TEE_TYPE_SM4,				  128, 128,  1,  1, 1, attr_secret_value_id},
	{TEE_TYPE_CHACHA20,           256, 256,  1,  1, 1, attr_secret_value_id},
	{TEE_TYPE_POLY1305,           256, 256,  1,  1, 1, attr_secret_value_id},
	{TEE_TYPE_HMAC_SM3,           80,  1024, 8,  1, 1, attr_secret_value_id},
	{TEE_TYPE_HMAC_SHA3_224,      8,   1024, 8,  1, 1, attr_secret_value_id},
	{TEE_TYPE_HMAC_SHA3_256,      8,   1024, 8,  1, 1, attr_secret_value_id},
	{TEE_TYPE_HMAC_SHA3_384,      8,   1088, 8,  1, 1, attr_secret_value_id},
	{TEE_TYPE_HMAC_SHA3_512,      8,   1152, 8,  1, 1, attr_secret_value_id},
	{TEE_TYPE_HKDF,               8,   4096, 8,  1, 1, attr_secret_value_id},
};

static pthread_mutex_t object_mutex = PTHREAD_MUTEX_INITIALIZER;

void object_lock(void)
{
	pthread_mutexattr_t mattr;
	static pthread_spinlock_t obj_mutex_init_lock;

	if (object_mutex == PTHREAD_MUTEX_INITIALIZER) {
		pthread_spin_lock(&obj_mutex_init_lock);
		if (object_mutex == PTHREAD_MUTEX_INITIALIZER) {
			pthread_mutexattr_init(&mattr);
			pthread_mutexattr_settype(&mattr, PTHREAD_MUTEX_RECURSIVE);
			pthread_mutex_init(&object_mutex, &mattr);
		}
		pthread_spin_unlock(&obj_mutex_init_lock);
	}
	pthread_mutex_lock(&object_mutex);
}

void object_unlock(void)
{
	pthread_mutex_unlock(&object_mutex);
}

static struct tee_object *object_find(void *id, size_t id_len)
{
	struct tee_object *obj = NULL, *ret = NULL;

	list_for_each_entry(obj, &storages, node) {
		if ((memcmp(obj->name, id, id_len) == 0) &&
			(strlen(obj->name) == id_len)) {
			ret = obj;
			break;
		}
	}

	return ret;
}

#define PERSIST_ACCESS_MASK (TEE_DATA_FLAG_ACCESS_READ | \
	TEE_DATA_FLAG_ACCESS_WRITE | TEE_DATA_FLAG_ACCESS_WRITE_META | \
	TEE_DATA_FLAG_SHARE_READ | TEE_DATA_FLAG_SHARE_WRITE)

static TEE_Result object_access_check(void *id, size_t ilen, uint32_t nflags)
{
	struct tee_object *obj = NULL;
	uint32_t oflags = 0;
	uint32_t flags = nflags & PERSIST_ACCESS_MASK;

	list_for_each_entry(obj, &storages, node) {
		if (memcmp(obj->name, id, ilen) != 0 ||
		    strlen(obj->name) != ilen)
			continue;

		oflags = obj->info.handleFlags & PERSIST_ACCESS_MASK;
		if ((oflags | flags) & TEE_DATA_FLAG_ACCESS_WRITE_META)
			return TEE_ERROR_ACCESS_CONFLICT;
		if ((oflags & (TEE_DATA_FLAG_SHARE_READ |
				TEE_DATA_FLAG_SHARE_WRITE)) !=
		    (flags & (TEE_DATA_FLAG_SHARE_READ |
				TEE_DATA_FLAG_SHARE_WRITE)))
			return TEE_ERROR_ACCESS_CONFLICT;
		if (((oflags | flags) & TEE_DATA_FLAG_ACCESS_READ) &&
		    !((oflags & flags) & TEE_DATA_FLAG_SHARE_READ))
			return TEE_ERROR_ACCESS_CONFLICT;
		if (((oflags | flags) & TEE_DATA_FLAG_ACCESS_WRITE) &&
		    !((oflags & flags) & TEE_DATA_FLAG_SHARE_WRITE))
			return TEE_ERROR_ACCESS_CONFLICT;
	}

	return TEE_SUCCESS;
}

/*
 * Normalize algorithm-specific attribute IDs to generic ECC IDs.
 * GP TEE Core API v1.3 defines both generic (ECC_PRIVATE_VALUE,
 * ECC_PUBLIC_VALUE_X) and algorithm-specific (ED25519_PUBLIC_VALUE,
 * X25519_PRIVATE_VALUE, etc.) attribute IDs for Edwards/Montgomery
 * curve types. Map the specific IDs to the generic ones used internally.
 */
static uint32_t normalize_attr_id(uint32_t objectType, uint32_t attrId)
{
	switch (objectType) {
	case TEE_TYPE_ED25519_PUBLIC_KEY:
	case TEE_TYPE_ED25519_KEYPAIR:
		if (attrId == TEE_ATTR_ED25519_PUBLIC_VALUE)
			return TEE_ATTR_ECC_PUBLIC_VALUE_X;
		if (attrId == TEE_ATTR_ED25519_PRIVATE_VALUE)
			return TEE_ATTR_ECC_PRIVATE_VALUE;
		break;
	case TEE_TYPE_X25519_PUBLIC_KEY:
	case TEE_TYPE_X25519_KEYPAIR:
		if (attrId == TEE_ATTR_X25519_PUBLIC_VALUE)
			return TEE_ATTR_ECC_PUBLIC_VALUE_X;
		if (attrId == TEE_ATTR_X25519_PRIVATE_VALUE)
			return TEE_ATTR_ECC_PRIVATE_VALUE;
		break;
	case TEE_TYPE_ED448_PUBLIC_KEY:
	case TEE_TYPE_ED448_KEYPAIR:
		if (attrId == TEE_ATTR_ED448_PUBLIC_VALUE)
			return TEE_ATTR_ECC_PUBLIC_VALUE_X;
		if (attrId == TEE_ATTR_ED448_PRIVATE_VALUE)
			return TEE_ATTR_ECC_PRIVATE_VALUE;
		break;
	case TEE_TYPE_X448_PUBLIC_KEY:
	case TEE_TYPE_X448_KEYPAIR:
		if (attrId == TEE_ATTR_X448_PUBLIC_VALUE)
			return TEE_ATTR_ECC_PUBLIC_VALUE_X;
		if (attrId == TEE_ATTR_X448_PRIVATE_VALUE)
			return TEE_ATTR_ECC_PRIVATE_VALUE;
		break;
	}
	return attrId;
}

static int object_populate_attr(TEE_Attribute *dst,
					   TEE_Attribute *src)
{
	if (!(src->attributeID & TEE_ATTR_FLAG_VALUE)) {
		TEE_Free(dst->content.ref.buffer);
		dst->content.ref.buffer =
			TEE_Malloc(src->content.ref.length, 0);
		if (!dst->content.ref.buffer)
			return TEE_ERROR_OUT_OF_MEMORY;

		memcpy(dst->content.ref.buffer,	src->content.ref.buffer,
				src->content.ref.length);
		dst->content.ref.length = src->content.ref.length;
	} else {
		dst->content.value.a = src->content.value.a;
		dst->content.value.b = src->content.value.b;
	}

	dst->attributeID = src->attributeID;
	return 0;
}

const struct object_attr *object_attr_of(uint32_t objectType)
{
	uint32_t i = 0;
	const struct object_attr *t = NULL;

	for (i = 0; i < ARRAY_SIZE(obj_attrs); i++) {
		if (obj_attrs[i].type == objectType) {
			t = &obj_attrs[i];
			break;
		}
	}

	return t;
}

void TEE_GetObjectInfo(
	TEE_ObjectHandle object,
	TEE_ObjectInfo *objectInfo)
{
	TEE_GetObjectInfo1(object, objectInfo);
}

TEE_Result TEE_GetObjectInfo1(
	TEE_ObjectHandle object,
	TEE_ObjectInfo *objectInfo)
{
	uint32_t flags = 0;
	struct tee_object *obj = NULL;

	if (!objectInfo)
		TEE_Panic(EFAULT);

	object_lock();

	obj = object_of(object);
	if (!obj)
		TEE_Panic(EBADF);

	flags = obj->info.handleFlags;

	memcpy(objectInfo, &obj->info, sizeof(TEE_ObjectInfo));

	if ((flags & TEE_HANDLE_FLAG_INITIALIZED) == 0)
		objectInfo->objectSize = 0;

	if ((flags & TEE_HANDLE_FLAG_PERSISTENT) == 0) {
		objectInfo->dataSize = 0;
		objectInfo->dataPosition = 0;
	} else {
		objectInfo->maxObjectSize = objectInfo->objectSize;
	}

	object_unlock();
	return TEE_SUCCESS;
}

void TEE_RestrictObjectUsage(
	TEE_ObjectHandle object,
	uint32_t objectUsage)
{
	TEE_RestrictObjectUsage1(object, objectUsage);
}

TEE_Result TEE_RestrictObjectUsage1(
	TEE_ObjectHandle object,
	uint32_t objectUsage)
{
	struct tee_object *obj = NULL;

	object_lock();

	obj = object_of(object);
	if (!obj)
		TEE_Panic(EBADF);

	obj->info.objectUsage &= objectUsage;

	object_unlock();
	return TEE_SUCCESS;
}

TEE_Result TEE_GetObjectBufferAttribute(
	TEE_ObjectHandle object, uint32_t attributeID,
	void *buffer, size_t *size)
{
	uint32_t i = 0;
	TEE_Result ret = TEE_ERROR_GENERIC;
	struct tee_object *obj = NULL;


	if (!buffer)
		return TEE_ERROR_SHORT_BUFFER;

	object_lock();

	obj = object_of(object);
	if (!obj) {
		ret = EBADF;
		goto out;
	}

	if (!size) {
		ret = EINVAL;
		goto out;
	}

	if (!(obj->info.handleFlags & TEE_HANDLE_FLAG_INITIALIZED)) {
		DMSG("Object isn't initialized\n");
		ret = EINVAL;
		goto out;
	}

	if (attributeID & TEE_ATTR_FLAG_VALUE) {
		DMSG("not a buffer attributeID\n");
		ret = EINVAL;
		goto out;
	}

	/* search from the attributes */
	for (i = 0; i < obj->attr_nr; i++) {
		if (obj->attr[i].attributeID == attributeID)
			break;
	}

	if (i == obj->attr_nr) {
		DMSG("attributeID 0x%x not found\n", attributeID);
		ret = TEE_ERROR_ITEM_NOT_FOUND;
		goto out;
	}

	if (!(obj->attr[i].attributeID & TEE_ATTR_FLAG_PUBLIC)) {
		if (!(obj->info.objectUsage & TEE_USAGE_EXTRACTABLE)) {
			DMSG("objectUsage isn't extractable!\n");
			ret = EACCES;
			goto out;
		}
	}

	if (*size < obj->attr[i].content.ref.length) {
		ret = TEE_ERROR_SHORT_BUFFER;
		goto out;
	}

	*size = obj->attr[i].content.ref.length;

	memcpy(buffer, obj->attr[i].content.ref.buffer, *size);

	ret = TEE_SUCCESS;

out:
	object_unlock();
	if (ret != TEE_SUCCESS &&
		ret != TEE_ERROR_SHORT_BUFFER &&
		ret != TEE_ERROR_ITEM_NOT_FOUND &&
		ret != TEE_ERROR_CORRUPT_OBJECT &&
		ret != TEE_ERROR_STORAGE_NOT_AVAILABLE)
		TEE_Panic(ret);
	return ret;
}

TEE_Result TEE_GetObjectValueAttribute(
	TEE_ObjectHandle object, uint32_t attributeID,
	uint32_t *a, uint32_t *b)
{
	uint32_t i = 0;
	TEE_Result ret = TEE_ERROR_GENERIC;
	struct tee_object *obj = NULL;

	object_lock();

	obj = object_of(object);
	if (!obj) {
		ret = EBADF;
		goto out;
	}

	if (!(obj->info.handleFlags & TEE_HANDLE_FLAG_INITIALIZED)) {
		DMSG("Object isn't initialized\n");
		ret = EINVAL;
		goto out;
	}

	if ((attributeID & TEE_ATTR_FLAG_VALUE) == 0) {
		DMSG("not a value attributeID\n");
		ret = EINVAL;
		goto out;
	}

	/* search from the attributes */
	for (i = 0; i < obj->attr_nr; i++) {
		if (obj->attr[i].attributeID == attributeID)
			break;
	}

	if (i == obj->attr_nr) {
		DMSG("attributeID 0x%x not found\n", attributeID);
		ret = TEE_ERROR_ITEM_NOT_FOUND;
		goto out;
	}

	if (!(obj->attr[i].attributeID & TEE_ATTR_FLAG_PUBLIC)) {
		if (!(obj->info.objectUsage & TEE_USAGE_EXTRACTABLE)) {
			DMSG("objectUsage isn't extractable!\n");
			ret = EACCES;
			goto out;
		}
	}

	if (a)
		*a = obj->attr[i].content.value.a;
	if (b)
		*b = obj->attr[i].content.value.b;

	ret = TEE_SUCCESS;

out:
	object_unlock();
	if (ret != TEE_SUCCESS &&
		ret != TEE_ERROR_ITEM_NOT_FOUND &&
		ret != TEE_ERROR_CORRUPT_OBJECT &&
		ret != TEE_ERROR_STORAGE_NOT_AVAILABLE)
		TEE_Panic(ret);
	return ret;
}

static void object_clear_attrs(struct tee_object *obj)
{
	TEE_Attribute *a = NULL;
	uint32_t i = 0;

	for (i = 0; i < obj->attr_nr; i++) {
		a = &obj->attr[i];

		if (!(a->attributeID & TEE_ATTR_FLAG_VALUE)) {
			mbedcrypto_zeroize(a->content.ref.buffer,
				a->content.ref.length);
			TEE_Free(a->content.ref.buffer);
		}
		memset(a, 0, sizeof(*a));
	}
}

static void __TEE_CloseObject(struct tee_object *obj)
{
	if (!obj)
		return;

	if (obj->info.handleFlags & TEE_HANDLE_FLAG_PERSISTENT) {
		list_del(&obj->node);
		close(obj->fd);
	}

	object_clear_attrs(obj);
	TEE_Free(obj->attr);
	object_free(obj);
}

void TEE_CloseObject(TEE_ObjectHandle object)
{
	struct tee_object *obj = NULL;

	if (object == TEE_HANDLE_NULL)
		return;

	object_lock();
	obj = object_of(object);
	if (obj)
		__TEE_CloseObject(obj);
	object_unlock();

	if (!obj)
		TEE_Panic(EBADF);
}

TEE_Result TEE_AllocateTransientObject(
	uint32_t objectType, uint32_t maxObjectSize,
	TEE_ObjectHandle *object)
{
	TEE_Attribute *attr = NULL;
	struct tee_object *obj = NULL;
	const struct object_attr *t = NULL;

	if (!object)
		TEE_Panic(EINVAL);

	t = object_attr_of(objectType);
	if (!t)
		return TEE_ERROR_NOT_SUPPORTED;

	if ((maxObjectSize < t->min_size) ||
		(maxObjectSize > t->max_size) ||
		(maxObjectSize % t->quantum))
		return TEE_ERROR_NOT_SUPPORTED;

	if (t->max_attr) {
		attr = TEE_Malloc(sizeof(TEE_Attribute) * t->max_attr,
						TEE_MALLOC_FILL_ZERO);
		if (!attr)
			return TEE_ERROR_OUT_OF_MEMORY;
	}

	object_lock();
	obj = object_alloc(sizeof(struct tee_object));
	if (!obj) {
		object_unlock();
		TEE_Free(attr);
		return TEE_ERROR_OUT_OF_MEMORY;
	}

	obj->info.objectType = objectType;
	obj->info.maxObjectSize = maxObjectSize;
	obj->info.objectUsage = 0xFFFFFFFF;
	obj->fd = -1;
	obj->attr = attr;
	obj->attr_nr = t->max_attr;
	*object = (TEE_ObjectHandle)obj->tag.idx;
	object_unlock();
	return TEE_SUCCESS;
}

void TEE_FreeTransientObject(TEE_ObjectHandle object)
{
	TEE_CloseObject(object);
}

static void __TEE_ResetTransientObject(struct tee_object *obj)
{
	if (!obj)
		return;

	object_clear_attrs(obj);
	obj->info.objectUsage = 0xFFFFFFFF;
	obj->info.handleFlags = 0x0;
}

void TEE_ResetTransientObject(TEE_ObjectHandle object)
{
	struct tee_object *obj = NULL;

	if (object == TEE_HANDLE_NULL)
		return;

	object_lock();
	obj = object_of(object);
	if (obj)
		__TEE_ResetTransientObject(obj);
	object_unlock();

	if (!obj)
		TEE_Panic(EBADF);
}

static inline uint32_t __TEE_Type2Usage(uint32_t objectType)
{
	uint32_t ret = 0;

	switch (objectType) {
	case TEE_TYPE_AES:
	case TEE_TYPE_DES:
	case TEE_TYPE_DES3:
	case TEE_TYPE_SM4:
	case TEE_TYPE_CHACHA20:
		ret = TEE_USAGE_MAC | TEE_USAGE_ENCRYPT | TEE_USAGE_DECRYPT;
		break;
	case TEE_TYPE_SM2_PKE_PUBLIC_KEY:
		ret = TEE_USAGE_ENCRYPT | TEE_USAGE_DECRYPT;
		break;

	case TEE_TYPE_HMAC_MD5:
	case TEE_TYPE_HMAC_SHA1:
	case TEE_TYPE_HMAC_SHA224:
	case TEE_TYPE_HMAC_SHA256:
	case TEE_TYPE_HMAC_SHA384:
	case TEE_TYPE_HMAC_SHA512:
	case TEE_TYPE_HMAC_SM3:
	case TEE_TYPE_HMAC_SHA3_224:
	case TEE_TYPE_HMAC_SHA3_256:
	case TEE_TYPE_HMAC_SHA3_384:
	case TEE_TYPE_HMAC_SHA3_512:
	case TEE_TYPE_POLY1305:
		ret = TEE_USAGE_MAC;
		break;

	case TEE_TYPE_RSA_KEYPAIR:
	case TEE_TYPE_DSA_KEYPAIR:
	case TEE_TYPE_ECDSA_KEYPAIR:
	case TEE_TYPE_ED25519_KEYPAIR:
	case TEE_TYPE_ED448_KEYPAIR:
	case TEE_TYPE_SM2_DSA_KEYPAIR:
		ret = TEE_USAGE_SIGN | TEE_USAGE_DECRYPT;
		/*
		 * TEE_USAGE_ENCRYPT and TEE_USAGE_VERIFY are
		 * only for the public part of this keypair
		 */
		ret |= TEE_USAGE_ENCRYPT | TEE_USAGE_VERIFY;
		break;
	case TEE_TYPE_SM2_PKE_KEYPAIR:
		ret = TEE_USAGE_ENCRYPT | TEE_USAGE_DECRYPT;
		break;

	case TEE_TYPE_RSA_PUBLIC_KEY:
		ret = TEE_USAGE_ENCRYPT | TEE_USAGE_VERIFY;
		break;

	case TEE_TYPE_DSA_PUBLIC_KEY:
	case TEE_TYPE_ECDSA_PUBLIC_KEY:
	case TEE_TYPE_SM2_DSA_PUBLIC_KEY:
	case TEE_TYPE_ED25519_PUBLIC_KEY:
	case TEE_TYPE_ED448_PUBLIC_KEY:
		ret = TEE_USAGE_VERIFY;
		break;

	case TEE_TYPE_DH_KEYPAIR:
	case TEE_TYPE_ECDH_KEYPAIR:
	case TEE_TYPE_X25519_KEYPAIR:
	case TEE_TYPE_X448_KEYPAIR:
	case TEE_TYPE_SM2_KEP_KEYPAIR:
	case TEE_TYPE_ECDH_PUBLIC_KEY:
	case TEE_TYPE_SM2_KEP_PUBLIC_KEY:
	case TEE_TYPE_X25519_PUBLIC_KEY:
	case TEE_TYPE_X448_PUBLIC_KEY:
	case TEE_TYPE_HKDF:
	case TEE_TYPE_GENERIC_SECRET:
		ret = TEE_USAGE_DERIVE;
		break;

	default:
		break;
	}

	return ret | TEE_USAGE_EXTRACTABLE;
}

TEE_Result TEE_PopulateTransientObject(
	TEE_ObjectHandle object, TEE_Attribute *attrs,
	uint32_t attrCount)
{
	uint32_t i = 0;
	TEE_Result ret = TEE_ERROR_GENERIC;
	uint32_t panic_code = 0;
	uint32_t src = 0, objsize = 0, populated = 0;
	const struct object_attr *t = NULL;
	struct tee_object *obj = NULL;


	if (!attrs)
		return TEE_ERROR_BAD_PARAMETERS;

	object_lock();

	obj = object_of(object);
	if (!obj) {
		ret = EBADF;
		goto out;
	}

	if (obj->info.handleFlags & TEE_HANDLE_FLAG_PERSISTENT) {
		ret = EFTYPE;
		goto out;
	}

	if (obj->info.handleFlags & TEE_HANDLE_FLAG_INITIALIZED) {
		ret = EEXIST;
		goto out;
	}

	t = object_attr_of(obj->info.objectType);
	if (!t) {
		ret = ENOTSUP;
		goto out;
	}

	objsize = roundup(obj->info.maxObjectSize, 8);

	for (src = 0 ; src < attrCount; src++) {
		uint32_t attr_id = normalize_attr_id(obj->info.objectType,
						     attrs[src].attributeID);

		for (i = 0; i < t->max_attr; i++) {
			if (t->attr_ids[i] == attr_id) {
				if (!(attr_id & TEE_ATTR_FLAG_VALUE)) {
					if (objsize < attrs[src].content.ref.length * 8) {
						DMSG("attr-objSize %d exceed maxObjectSize %d\n",
							attrs[src].content.ref.length * 8, objsize);
						panic_code = TEE_PANIC_BAD_PARAMETERS;
						ret = E2BIG;
						goto out;
					}
				} else {
					if (!attrs[src].content.value.a && !attrs[src].content.value.b) {
						DMSG("value all zero\n");
						ret = TEE_ERROR_BAD_PARAMETERS;
						goto out;
					}
				}

				if (object_populate_attr(&obj->attr[i], &attrs[src])) {
					ret = ENOMEM;
					goto out;
				}
				obj->attr[i].attributeID = attr_id;
				populated++;
				break;
			}
		}

		/* not found */
		if (i == t->max_attr) {
			panic_code = TEE_PANIC_BAD_PARAMETERS;
			ret = ESRCH;
			goto out;
		}
	}

	if (populated < t->min_attr) {
		panic_code = TEE_PANIC_BAD_PARAMETERS;
		ret = ENOSR;
		DMSG("lack of necessary attr\n");
		goto out;
	}

	/* Auto-populate curve for 25519/448 types when not explicitly provided */
	if (obj->info.objectType == TEE_TYPE_ED25519_PUBLIC_KEY ||
	    obj->info.objectType == TEE_TYPE_ED25519_KEYPAIR ||
	    obj->info.objectType == TEE_TYPE_X25519_PUBLIC_KEY ||
	    obj->info.objectType == TEE_TYPE_X25519_KEYPAIR) {
		uint32_t curve_idx = t->max_attr - 1;

		if (obj->attr[curve_idx].attributeID != TEE_ATTR_ECC_CURVE) {
			obj->attr[curve_idx].attributeID = TEE_ATTR_ECC_CURVE;
			obj->attr[curve_idx].content.value.a = TEE_ECC_CURVE_25519;
			obj->attr[curve_idx].content.value.b = 0;
		}
	}

	if (obj->info.objectType == TEE_TYPE_ED448_PUBLIC_KEY ||
	    obj->info.objectType == TEE_TYPE_ED448_KEYPAIR ||
	    obj->info.objectType == TEE_TYPE_X448_PUBLIC_KEY ||
	    obj->info.objectType == TEE_TYPE_X448_KEYPAIR) {
		uint32_t curve_idx = t->max_attr - 1;

		if (obj->attr[curve_idx].attributeID != TEE_ATTR_ECC_CURVE) {
			obj->attr[curve_idx].attributeID = TEE_ATTR_ECC_CURVE;
			obj->attr[curve_idx].content.value.a = TEE_ECC_CURVE_448;
			obj->attr[curve_idx].content.value.b = 0;
		}
	}

	if (obj->info.objectType == TEE_TYPE_RSA_KEYPAIR) {
		if ((populated != t->min_attr) && (populated != t->max_attr)) {
			panic_code = TEE_PANIC_BAD_PARAMETERS;
			ret = ENOSR;
			DMSG("lack of necessary rsa attr\n");
			goto out;
		}
	}

	obj->info.objectUsage &= __TEE_Type2Usage(obj->info.objectType);

	obj->info.objectSize = min((size_t)obj->info.maxObjectSize,
				obj->attr[0].content.ref.length * 8);
	obj->info.handleFlags |= TEE_HANDLE_FLAG_INITIALIZED;

	object_unlock();
	return TEE_SUCCESS;

out:
	if (obj)
		object_clear_attrs(obj);
	object_unlock();
	if (ret == TEE_ERROR_BAD_PARAMETERS)
		return ret;
	return __TEE_PanicOrDie(ret, panic_code);
}

void TEE_InitRefAttribute(TEE_Attribute *attr,
	uint32_t attributeID, void *buffer, size_t length)
{
	if ((!attr) || (attributeID & TEE_ATTR_FLAG_VALUE)
		|| (!buffer) || (length == 0))
		TEE_Panic(EINVAL);

	attr->attributeID = attributeID;
	attr->content.ref.buffer = buffer;
	attr->content.ref.length = length;
}

void TEE_InitValueAttribute(TEE_Attribute *attr,
	uint32_t attributeID, uint32_t a, uint32_t b)
{
	if ((!attr) || !(attributeID & TEE_ATTR_FLAG_VALUE))
		TEE_Panic(EINVAL);

	attr->attributeID = attributeID;
	attr->content.value.a = a;
	attr->content.value.b = b;
}

void TEE_CopyObjectAttributes(
	TEE_ObjectHandle destObject,
	TEE_ObjectHandle srcObject)
{
	TEE_CopyObjectAttributes1(destObject, srcObject);
}

TEE_Result TEE_CopyObjectAttributes1(
	TEE_ObjectHandle destObject,
	TEE_ObjectHandle srcObject)
{
	uint32_t i = 0, j = 0, populated = 0;
	TEE_Result ret = TEE_ERROR_GENERIC;
	uint32_t panic_code = 0;
	const struct object_attr *t = NULL;
	struct tee_object *sobj = NULL;
	struct tee_object *dobj = NULL;


	object_lock();

	sobj = object_of(srcObject);
	if (!sobj) {
		ret = EBADF;
		goto err;
	}

	dobj = object_of(destObject);
	if (!dobj) {
		ret = EBADF;
		goto err;
	}

	if (!(sobj->info.handleFlags & TEE_HANDLE_FLAG_INITIALIZED)) {
		ret = EINVAL;
		goto err;
	}

	if (dobj->info.handleFlags & TEE_HANDLE_FLAG_INITIALIZED) {
		ret = EEXIST;
		goto err;
	}

	if (dobj->info.handleFlags & TEE_HANDLE_FLAG_PERSISTENT) {
		ret = EFTYPE;
		goto err;
	}

	t = object_attr_of(dobj->info.objectType);
	if (!t) {
		ret = ENOTSUP;
		goto err;
	}

	if (dobj->info.maxObjectSize < sobj->info.objectSize) {
		panic_code = TEE_PANIC_BAD_PARAMETERS;
		ret = E2BIG;
		goto err;
	}

	if (dobj->info.objectType == sobj->info.objectType) {
		for (i = 0; i < sobj->attr_nr; i++) {
			if (object_populate_attr(&dobj->attr[i], &sobj->attr[i])) {
				ret = ENOMEM;
				goto err;
			}
		}
		dobj->attr_nr = sobj->attr_nr;
		goto out;
	}

	if (t->attr_ids[0] == TEE_ATTR_SECRET_VALUE) {
		panic_code = TEE_PANIC_BAD_PARAMETERS;
		ret = ENOTSUP;
		goto err;
	}

	for (j = 0; j < t->max_attr; j++) {
		for (i = 0; i < sobj->attr_nr; i++) {
			if (t->attr_ids[j] == sobj->attr[i].attributeID) {
				if (object_populate_attr(&dobj->attr[j], &sobj->attr[i])) {
					ret = ENOMEM;
					goto err;
				}
				populated++;
				break;
			}
		}

		if (i == sobj->attr_nr) {
			panic_code = TEE_PANIC_BAD_PARAMETERS;
			ret = ENOSR;
			goto err;
		}
	}

	if (populated < t->min_attr) {
		panic_code = TEE_PANIC_BAD_PARAMETERS;
		ret = ENOSR;
		goto err;
	}

out:
	dobj->info.objectUsage &= sobj->info.objectUsage;
	dobj->info.objectUsage &= __TEE_Type2Usage(dobj->info.objectType);
	dobj->info.objectSize = sobj->info.objectSize;
	dobj->info.handleFlags |= TEE_HANDLE_FLAG_INITIALIZED;
	object_unlock();
	return TEE_SUCCESS;

err:
	if (dobj)
		object_clear_attrs(dobj);
	object_unlock();
	return __TEE_PanicOrDie(ret, panic_code);
}

static inline void object_prepare_path(char *path,
	void *objectID, size_t objectIDLen)
{
	int len = strlen(PERSISTENT_OBJ_PATH);

	memcpy(path, PERSISTENT_OBJ_PATH, len);
	memcpy(path + len, objectID, objectIDLen);
	path[objectIDLen + len] = 0;
}

/* ':' prefixes internal names, which TEE object IDs cannot contain. */
static inline void object_prepare_tmp_path(char *path)
{
	snprintf(path, NAME_MAX, "%s:tmp.%d", PERSISTENT_OBJ_PATH,
		(int)gettid());
}

static void object_remove_persistent(struct tee_object *obj)
{
	char objpath[NAME_MAX];

	object_prepare_path(objpath, obj->name, strlen(obj->name));
	remove(objpath);
}

static int persist_rw(int fd, void *buf, size_t len, off_t off, bool write_op)
{
	char *p = buf;
	size_t done = 0;
	ssize_t n = 0;

	if (len == 0)
		return 0;
	if (lseek(fd, off, SEEK_SET) < 0)
		return -1;
	while (done < len) {
		if (write_op)
			n = write(fd, p + done, len - done);
		else
			n = read(fd, p + done, len - done);
		if (n <= 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		done += n;
	}
	return 0;
}

static uint64_t object_off_max(void)
{
	return ((uint64_t)1 << (sizeof(off_t) * 8 - 1)) - 1;
}

static TEE_Result persist_write_error(void)
{
	return (errno == ENOSPC) ? TEE_ERROR_STORAGE_NO_SPACE :
		TEE_ERROR_STORAGE_NOT_AVAILABLE;
}

static TEE_Result persist_load_object(int fd, off_t file_size,
	struct tee_object *obj, TEE_ObjectInfo *info)
{
	struct persist_obj_hdr hdr;
	struct persist_attr loads[PERSIST_OBJ_MAX_ATTRS];
	unsigned char hbuf[PERSIST_OBJ_HDR_LEN], abuf[PERSIST_ATTR_LEN];
	const struct object_attr *t = NULL;
	struct persist_attr *a = NULL;
	TEE_Attribute *attr = NULL;
	off_t off = PERSIST_OBJ_HDR_LEN;
	uint32_t i = 0, j = 0, max_ref = 0;
	TEE_Result ret = TEE_SUCCESS;

	if (file_size < PERSIST_OBJ_HDR_LEN ||
	    persist_rw(fd, hbuf, sizeof(hbuf), 0, false) < 0)
		return TEE_ERROR_CORRUPT_OBJECT;

	hdr.magic = load32h(hbuf);
	hdr.object_type = load32h(hbuf + 4);
	hdr.object_size = load32h(hbuf + 8);
	hdr.max_object_size = load32h(hbuf + 12);
	hdr.object_usage = load32h(hbuf + 16);
	hdr.attr_nr = load32h(hbuf + 20);
	if (hdr.magic != PERSIST_OBJ_MAGIC)
		return TEE_ERROR_CORRUPT_OBJECT;

	t = object_attr_of(hdr.object_type);
	if (!t || hdr.attr_nr < t->min_attr ||
	    hdr.attr_nr > t->max_attr ||
	    hdr.attr_nr > PERSIST_OBJ_MAX_ATTRS ||
	    hdr.object_size > hdr.max_object_size ||
	    hdr.max_object_size < t->min_size ||
	    hdr.max_object_size > t->max_size ||
	    (hdr.max_object_size % t->quantum) != 0)
		return TEE_ERROR_CORRUPT_OBJECT;

	max_ref = (hdr.max_object_size + 7) / 8;
	for (i = 0; i < hdr.attr_nr; i++) {
		a = &loads[i];
		if (file_size - off < PERSIST_ATTR_LEN ||
		    persist_rw(fd, abuf, sizeof(abuf), off, false) < 0)
			return TEE_ERROR_CORRUPT_OBJECT;
		off += PERSIST_ATTR_LEN;
		a->attribute_id = load32h(abuf);
		a->length = load32h(abuf + 4);
		a->a = load32h(abuf + 8);
		a->b = load32h(abuf + 12);
		if (a->attribute_id == 0)
			return TEE_ERROR_CORRUPT_OBJECT;
		for (j = 0; j < t->max_attr; j++) {
			if (t->attr_ids[j] == a->attribute_id)
				break;
		}
		if (j == t->max_attr)
			return TEE_ERROR_CORRUPT_OBJECT;
		for (j = 0; j < i; j++) {
			if (loads[j].attribute_id == a->attribute_id)
				return TEE_ERROR_CORRUPT_OBJECT;
		}
		if (a->attribute_id & TEE_ATTR_FLAG_VALUE) {
			if (a->length != 0)
				return TEE_ERROR_CORRUPT_OBJECT;
			continue;
		}
		if (a->length == 0 || a->length > max_ref ||
		    (uint64_t)off + a->length > (uint64_t)file_size)
			return TEE_ERROR_CORRUPT_OBJECT;
		a->payload_off = off;
		off += a->length;
	}

	if (t->max_attr != 0 &&
	    t->attr_ids[0] == TEE_ATTR_SECRET_VALUE &&
	    (uint64_t)loads[0].length * 8 < hdr.object_size)
		return TEE_ERROR_CORRUPT_OBJECT;

	memset(info, 0, sizeof(*info));
	info->objectType = hdr.object_type;
	info->objectSize = hdr.object_size;
	info->maxObjectSize = hdr.max_object_size;
	info->objectUsage = hdr.object_usage;
	if ((uint64_t)(file_size - off) > TEE_DATA_MAX_POSITION_LONG)
		return TEE_ERROR_CORRUPT_OBJECT;
	info->dataSize = file_size - off;
	info->dataPosition = 0;
	info->handleFlags = TEE_HANDLE_FLAG_PERSISTENT |
		TEE_HANDLE_FLAG_INITIALIZED;
	if (!obj)
		return TEE_SUCCESS;

	obj->data_off = off;
	obj->info = *info;
	if (hdr.attr_nr == 0)
		return TEE_SUCCESS;

	obj->attr = TEE_Malloc(sizeof(TEE_Attribute) * hdr.attr_nr,
			TEE_MALLOC_FILL_ZERO);
	if (!obj->attr)
		return TEE_ERROR_OUT_OF_MEMORY;
	obj->attr_nr = hdr.attr_nr;

	for (i = 0; i < hdr.attr_nr; i++) {
		attr = &obj->attr[i];
		attr->attributeID = loads[i].attribute_id;
		if (attr->attributeID & TEE_ATTR_FLAG_VALUE) {
			attr->content.value.a = loads[i].a;
			attr->content.value.b = loads[i].b;
			continue;
		}
		attr->content.ref.length = loads[i].length;
		if (loads[i].length == 0)
			continue;
		attr->content.ref.buffer = TEE_Malloc(loads[i].length, 0);
		if (!attr->content.ref.buffer) {
			ret = TEE_ERROR_OUT_OF_MEMORY;
			break;
		}
		if (persist_rw(fd, attr->content.ref.buffer,
				loads[i].length, loads[i].payload_off,
				false) < 0) {
			ret = TEE_ERROR_CORRUPT_OBJECT;
			break;
		}
	}

	if (ret == TEE_SUCCESS)
		return ret;

	object_clear_attrs(obj);
	TEE_Free(obj->attr);
	obj->attr = NULL;
	obj->attr_nr = 0;
	return ret;
}

static TEE_Result persist_store_object(struct tee_object *obj, int fd,
	void *initialData, size_t initialDataLen)
{
	unsigned char hbuf[PERSIST_OBJ_HDR_LEN], abuf[PERSIST_ATTR_LEN];
	TEE_Attribute *a = NULL;
	uint32_t i = 0, count = 0, len = 0;
	off_t off = PERSIST_OBJ_HDR_LEN;

	for (i = 0; i < obj->attr_nr; i++) {
		if (obj->attr[i].attributeID)
			count++;
	}

	store32h(PERSIST_OBJ_MAGIC, hbuf);
	store32h(obj->info.objectType, hbuf + 4);
	store32h(obj->info.objectSize, hbuf + 8);
	store32h(obj->info.maxObjectSize, hbuf + 12);
	store32h(obj->info.objectUsage, hbuf + 16);
	store32h(count, hbuf + 20);
	if (persist_rw(fd, hbuf, sizeof(hbuf), 0, true) < 0)
		return persist_write_error();

	for (i = 0; i < obj->attr_nr; i++) {
		a = &obj->attr[i];
		if (!a->attributeID)
			continue;
		memset(abuf, 0, sizeof(abuf));
		store32h(a->attributeID, abuf);
		if (a->attributeID & TEE_ATTR_FLAG_VALUE) {
			store32h(a->content.value.a, abuf + 8);
			store32h(a->content.value.b, abuf + 12);
			len = 0;
		} else {
			len = a->content.ref.length;
			store32h(len, abuf + 4);
		}
		if (persist_rw(fd, abuf, sizeof(abuf), off, true) < 0)
			return persist_write_error();
		off += sizeof(abuf);
		if (len) {
			if (persist_rw(fd, a->content.ref.buffer, len, off,
					true) < 0)
				return persist_write_error();
			off += len;
		}
	}

	obj->data_off = off;
	if (initialData && initialDataLen > 0) {
		if (persist_rw(fd, initialData, initialDataLen, off,
				true) < 0)
			return persist_write_error();
		obj->info.dataSize = initialDataLen;
	}
	return TEE_SUCCESS;
}

TEE_Result TEE_OpenPersistentObject(
	uint32_t storageID, void *objectID, size_t objectIDLen,
	uint32_t flags, TEE_ObjectHandle *object)
{
	int fd = -1;
	TEE_Result ret = TEE_ERROR_GENERIC;
	char objpath[NAME_MAX];
	struct tee_object *obj = NULL;
	struct stat s;

	if (!object)
		TEE_Panic(EFAULT);
	*object = TEE_HANDLE_NULL;

	if (objectIDLen > TEE_OBJECT_ID_MAX_LEN)
		return __TEE_PanicOrReturn(TEE_PANIC_BAD_PARAMETERS);

	if (!objectID || INVALID_STORAGEID(storageID))
		return TEE_ERROR_ITEM_NOT_FOUND;

	if (__TEE_CheckObjectID(objectID, objectIDLen) != TEE_SUCCESS)
		return TEE_ERROR_ITEM_NOT_FOUND;

	if (INVALID_FLAG(flags))
		TEE_Panic(EINVAL);

	object_lock();

	ret = object_access_check(objectID, objectIDLen, flags);
	if (ret != TEE_SUCCESS)
		goto out;

	object_prepare_path(objpath, objectID, objectIDLen);

	ret = TEE_ERROR_GENERIC;

	fd = open(objpath, O_FLAG(flags));
	if (fd < 0) {
		ret = TEE_ERROR_ITEM_NOT_FOUND;
		if (errno == ENOENT)
			DMSG("open %s failed errno %d\n", objpath, errno);
		else
			EMSG("open %s failed errno %d\n", objpath, errno);
		goto out;
	}

	obj = object_alloc(sizeof(struct tee_object));
	if (!obj) {
		ret = TEE_ERROR_OUT_OF_MEMORY;
		goto out;
	}

	obj->fd = fd;
	INIT_LIST_HEAD(&obj->node);
	memcpy(obj->name, objectID, objectIDLen);
	obj->name[objectIDLen] = 0;

	if (fstat(fd, &s) != 0) {
		ret = TEE_ERROR_GENERIC;
		goto free_obj;
	}

	ret = persist_load_object(fd, s.st_size, obj, &obj->info);
	if (ret != TEE_SUCCESS) {
		if (ret == TEE_ERROR_CORRUPT_OBJECT)
			remove(objpath);
		goto free_obj;
	}

	obj->info.handleFlags = TEE_HANDLE_FLAG_PERSISTENT |
		TEE_HANDLE_FLAG_INITIALIZED | (flags & PERSIST_ACCESS_MASK);
	list_add_tail(&obj->node, &storages);
	*object = (TEE_ObjectHandle)obj->tag.idx;

	object_unlock();
	return TEE_SUCCESS;

free_obj:
	close(fd);
	fd = -1;
	object_free(obj);
out:
	if (fd >= 0)
		close(fd);
	object_unlock();
	return ret;
}

TEE_Result TEE_CreatePersistentObject(
	uint32_t storageID, void *objectID,
	size_t objectIDLen, uint32_t flags,
	TEE_ObjectHandle attributes, void *initialData,
	size_t initialDataLen, TEE_ObjectHandle *object)
{
	int fd = -1, i = 0;
	TEE_Result ret = TEE_ERROR_GENERIC;
	char objpath[NAME_MAX];
	char tmppath[NAME_MAX];
	struct tee_object *obj = NULL;
	struct tee_object *attr_obj = NULL;
	bool overwrite = (flags & TEE_DATA_FLAG_OVERWRITE) != 0;

	if (!object)
		TEE_Panic(EFAULT);
	*object = TEE_HANDLE_NULL;

	if (objectIDLen > TEE_OBJECT_ID_MAX_LEN)
		return __TEE_PanicOrReturn(TEE_PANIC_BAD_PARAMETERS);

	if (!objectID || INVALID_STORAGEID(storageID))
		return TEE_ERROR_ITEM_NOT_FOUND;

	if (__TEE_CheckObjectID(objectID, objectIDLen) != TEE_SUCCESS)
		return TEE_ERROR_ITEM_NOT_FOUND;

	if (INVALID_FLAG(flags))
		TEE_Panic(EINVAL);

	object_lock();

	object_prepare_path(objpath, objectID, objectIDLen);
	if (overwrite)
		object_prepare_tmp_path(tmppath);

	if (initialDataLen > TEE_DATA_MAX_POSITION_LONG) {
		ret = TEE_ERROR_OVERFLOW;
		goto out;
	}

	ret = object_access_check(objectID, objectIDLen, flags);
	if (ret != TEE_SUCCESS)
		goto out;

	if (overwrite) {
		/* A stale temp object is an interrupted create; not visible. */
		remove(tmppath);
		fd = open(tmppath, O_RDWR | O_CREAT | O_EXCL);
	} else {
		fd = open(objpath, O_RDWR | O_CREAT | O_EXCL);
	}
	if (fd < 0) {
		if (errno == EEXIST)
			ret = TEE_ERROR_ACCESS_CONFLICT;
		else if (errno == ENOSPC)
			ret = TEE_ERROR_STORAGE_NO_SPACE;
		else if (errno == ENOMEM)
			ret = TEE_ERROR_OUT_OF_MEMORY;
		else
			ret = TEE_ERROR_STORAGE_NOT_AVAILABLE;
		EMSG("create %s failed (%d)\n",
			overwrite ? tmppath : objpath, errno);
		goto out;
	}

	obj = object_alloc(sizeof(struct tee_object));
	if (!obj) {
		ret = TEE_ERROR_OUT_OF_MEMORY;
		goto out;
	}

	obj->fd = fd;
	INIT_LIST_HEAD(&obj->node);
	memcpy(obj->name, objectID, objectIDLen);
	obj->name[objectIDLen] = 0;

	if (attributes) {
		attr_obj = object_of(attributes);
		if (!attr_obj) {
			ret = EBADF;
			goto out;
		}
		if (!(attr_obj->info.handleFlags & TEE_HANDLE_FLAG_INITIALIZED)) {
			ret = EINVAL;
			goto out;
		}

		obj->attr = TEE_Malloc(sizeof(TEE_Attribute) *
					   attr_obj->attr_nr, TEE_MALLOC_FILL_ZERO);
		if (!obj->attr) {
			ret = TEE_ERROR_OUT_OF_MEMORY;
			goto out;
		}

		obj->attr_nr = attr_obj->attr_nr;
		for (i = 0; i < obj->attr_nr; i++) {
			if (object_populate_attr(&obj->attr[i], &attr_obj->attr[i])) {
				ret = TEE_ERROR_OUT_OF_MEMORY;
				goto out;
			}
		}

		obj->info.objectType = attr_obj->info.objectType;
		obj->info.objectUsage = attr_obj->info.objectUsage;
		obj->info.objectSize = attr_obj->info.objectSize;
		obj->info.maxObjectSize = attr_obj->info.maxObjectSize;
	} else {
		obj->info.objectType = TEE_TYPE_DATA;
	}

	ret = persist_store_object(obj, fd, initialData, initialDataLen);
	if (ret != TEE_SUCCESS)
		goto out;

	if (fsync(fd) != 0) {
		ret = persist_write_error();
		goto out;
	}

	/* Publish the complete object under its real name in one rename. */
	if (overwrite && rename(tmppath, objpath) != 0) {
		ret = persist_write_error();
		goto out;
	}

	obj->info.handleFlags = TEE_HANDLE_FLAG_PERSISTENT |
		TEE_HANDLE_FLAG_INITIALIZED | (flags & PERSIST_ACCESS_MASK);
	*object = (TEE_ObjectHandle)obj->tag.idx;
	list_add_tail(&obj->node, &storages);
	object_unlock();
	return TEE_SUCCESS;

out:
	if (fd >= 0) {
		close(fd);
		if (!overwrite)
			remove(objpath);
		fd = -1;
	}
	if (overwrite)
		remove(tmppath);
	__TEE_CloseObject(obj);
	object_unlock();
	if (ret != TEE_SUCCESS &&
		ret != TEE_ERROR_ITEM_NOT_FOUND &&
		ret != TEE_ERROR_OUT_OF_MEMORY &&
		ret != TEE_ERROR_ACCESS_CONFLICT &&
		ret != TEE_ERROR_STORAGE_NO_SPACE &&
		ret != TEE_ERROR_CORRUPT_OBJECT &&
		ret != TEE_ERROR_OVERFLOW &&
		ret != TEE_ERROR_STORAGE_NOT_AVAILABLE)
		TEE_Panic(ret);
	return ret;
}

void TEE_CloseAndDeletePersistentObject(
	TEE_ObjectHandle object)
{
	TEE_CloseAndDeletePersistentObject1(object);
}

TEE_Result TEE_CloseAndDeletePersistentObject1(
	TEE_ObjectHandle object)
{
	char objpath[NAME_MAX];
	struct tee_object *obj = NULL;
	TEE_Result ret = TEE_ERROR_GENERIC;


	if (object == TEE_HANDLE_NULL)
		return TEE_SUCCESS;

	object_lock();

	obj = object_of(object);
	if (!obj) {
		ret = EBADF;
		goto out;
	}

	if (!(obj->info.handleFlags & TEE_DATA_FLAG_ACCESS_WRITE_META)) {
		ret = EACCES;
		goto out;
	}

	object_prepare_path(objpath, obj->name, strlen(obj->name));

	__TEE_CloseObject(obj);

	if (remove(objpath) != 0) {
		EMSG("remove %s failed %d\n", objpath, errno);
		ret = TEE_ERROR_STORAGE_NOT_AVAILABLE;
		goto out;
	}

	ret = TEE_SUCCESS;

out:
	object_unlock();
	if (ret != TEE_SUCCESS &&
		ret != TEE_ERROR_STORAGE_NOT_AVAILABLE)
		TEE_Panic(ret);
	return ret;
}

TEE_Result TEE_RenamePersistentObject(
	TEE_ObjectHandle object, void *newObjectID,
	size_t newObjectIDLen)
{
	struct stat sb;
	TEE_Result ret = TEE_ERROR_GENERIC;
	char oldpath[NAME_MAX];
	char newpath[NAME_MAX];
	struct tee_object *obj = NULL;

	if (!newObjectID)
		TEE_Panic(EINVAL);

	if (newObjectIDLen > TEE_OBJECT_ID_MAX_LEN)
		return __TEE_PanicOrReturn(TEE_PANIC_BAD_PARAMETERS);

	if (__TEE_CheckObjectID(newObjectID, newObjectIDLen) != TEE_SUCCESS)
		return TEE_ERROR_BAD_PARAMETERS;

	object_lock();

	obj = object_of(object);
	if (!obj) {
		ret = EBADF;
		goto out;
	}

	if (!(obj->info.handleFlags & TEE_HANDLE_FLAG_PERSISTENT)) {
		ret = EFTYPE;
		goto out;
	}

	if (!(obj->info.handleFlags & TEE_DATA_FLAG_ACCESS_WRITE_META)) {
		ret = EACCES;
		goto out;
	}

	object_prepare_path(oldpath, obj->name, strlen(obj->name));
	object_prepare_path(newpath, newObjectID, newObjectIDLen);

	if (object_find(newObjectID, newObjectIDLen) ||
		stat(newpath, &sb) == 0) {
		ret = TEE_ERROR_ACCESS_CONFLICT;
		goto out;
	}

	ret = rename(oldpath, newpath);
	if (ret != 0) {
		EMSG("rename %s -> %s failed errno %d\n",
			oldpath, newpath, errno);
		ret = (errno == ENOSPC || errno == ENOMEM || errno == EIO) ?
			TEE_ERROR_STORAGE_NOT_AVAILABLE :
			TEE_ERROR_ACCESS_CONFLICT;
		goto out;
	}

	memcpy(obj->name, newObjectID, newObjectIDLen);
	obj->name[newObjectIDLen] = 0;

	ret = TEE_SUCCESS;

out:
	object_unlock();

	if (ret != TEE_SUCCESS &&
		ret != TEE_ERROR_ACCESS_CONFLICT &&
		ret != TEE_ERROR_STORAGE_NOT_AVAILABLE &&
		ret != TEE_ERROR_CORRUPT_OBJECT)
		TEE_Panic(ret);
	return ret;
}

static void __TEE_ResetPersistentObjectEnumerator(
	struct object_enumerator *p)
{
	if (p && p->dir) {
		closedir(p->dir);
		p->dir = NULL;
	}
}

TEE_Result TEE_AllocatePersistentObjectEnumerator(
	TEE_ObjectEnumHandle *objectEnumerator)
{
	struct object_enumerator *p = NULL;

	p = object_alloc(sizeof(struct object_enumerator));
	if (!p)
		return TEE_ERROR_OUT_OF_MEMORY;

	__TEE_ResetPersistentObjectEnumerator(p);

	*objectEnumerator = (TEE_ObjectEnumHandle)p->tag.idx;

	return TEE_SUCCESS;
}

void TEE_ResetPersistentObjectEnumerator(
	TEE_ObjectEnumHandle objectEnumerator)
{
	struct object_enumerator *p = NULL;

	if (!objectEnumerator)
		TEE_Panic(EINVAL);

	object_lock();

	p = object_of(objectEnumerator);
	__TEE_ResetPersistentObjectEnumerator(p);
	object_unlock();

	if (!p)
		TEE_Panic(EBADF);
}

void TEE_FreePersistentObjectEnumerator(
	TEE_ObjectEnumHandle objectEnumerator)
{
	struct object_enumerator *p = NULL;

	if (objectEnumerator == TEE_HANDLE_NULL)
		return;

	object_lock();

	p = object_of(objectEnumerator);
	if (p) {
		__TEE_ResetPersistentObjectEnumerator(p);
		object_free(p);
	}
	object_unlock();

	if (!p)
		TEE_Panic(EBADF);
}

static bool object_name_internal(const char *name)
{
	return (strcmp(name, ".") == 0) || (strcmp(name, "..") == 0) ||
		(strchr(name, ':') != NULL);
}

TEE_Result TEE_StartPersistentObjectEnumerator(
	TEE_ObjectEnumHandle objectEnumerator, uint32_t storageID)
{
	DIR *dir = NULL;
	TEE_Result ret = TEE_ERROR_GENERIC;
	struct dirent *dent = NULL;
	struct object_enumerator *p = NULL;

	if (INVALID_STORAGEID(storageID))
		return TEE_ERROR_ITEM_NOT_FOUND;

	object_lock();

	p = object_of(objectEnumerator);
	if (!p) {
		ret = EBADF;
		goto out;
	}

	if (p->dir) {
		ret = EEXIST;
		goto out;
	}

	dir = opendir(PERSISTENT_OBJ_PATH);
	if (!dir) {
		ret = TEE_ERROR_ITEM_NOT_FOUND;
		goto out;
	}

	for (;;) {
		dent = readdir(dir);
		if (!dent) {
			ret = TEE_ERROR_ITEM_NOT_FOUND;
			closedir(dir);
			goto out;
		}
		if (!object_name_internal(dent->d_name))
			break;
	}

	rewinddir(dir);

	p->dir = dir;
	ret = TEE_SUCCESS;

out:
	object_unlock();
	if (ret != TEE_SUCCESS &&
		ret != TEE_ERROR_ITEM_NOT_FOUND &&
		ret != TEE_ERROR_STORAGE_NOT_AVAILABLE) {
		TEE_FreePersistentObjectEnumerator(objectEnumerator);
		TEE_Panic(ret);
	}
	return ret;
}

TEE_Result TEE_GetNextPersistentObject(
	TEE_ObjectEnumHandle objectEnumerator,
	TEE_ObjectInfo *objectInfo, void *objectID,
	size_t *objectIDLen)
{
	struct dirent *dent = NULL;
	struct tee_object *obj = NULL;
	struct object_enumerator *p = NULL;
	TEE_Result ret = TEE_SUCCESS;
	TEE_ObjectInfo info;
	struct stat s;
	char objpath[NAME_MAX];
	size_t len = 0;
	int fd = -1;

	object_lock();

	if ((!objectIDLen) || (!objectID)) {
		ret = EFAULT;
		goto out;
	}

	p = object_of(objectEnumerator);
	if (!p) {
		ret = EBADF;
		goto out;
	}

	if (!p->dir) {
		ret = TEE_ERROR_ITEM_NOT_FOUND;
		goto out;
	}

	for (;;) {
		dent = readdir(p->dir);
		if (!dent) {
			ret = TEE_ERROR_ITEM_NOT_FOUND;
			goto out;
		}

		if (object_name_internal(dent->d_name))
			continue;

		len = strlen(dent->d_name);
		if (len > TEE_OBJECT_ID_MAX_LEN) {
			EMSG("filename %s too long\n", dent->d_name);
			ret = TEE_ERROR_CORRUPT_OBJECT;
			goto out;
		}

		object_prepare_path(objpath, dent->d_name, len);
		if (stat(objpath, &s) != 0 || !S_ISREG(s.st_mode))
			continue;

		if (objectInfo) {
			obj = object_find(dent->d_name, len);
			if (obj) {
				memcpy(objectInfo, &obj->info,
					sizeof(TEE_ObjectInfo));
			} else {
				fd = open(objpath, O_RDONLY);
				if (fd < 0) {
					ret = TEE_ERROR_STORAGE_NOT_AVAILABLE;
					goto out;
				}
				ret = persist_load_object(fd, s.st_size,
						NULL, &info);
				close(fd);
				fd = -1;
				if (ret == TEE_ERROR_CORRUPT_OBJECT) {
					remove(objpath);
					*objectIDLen = len;
					memcpy(objectID, dent->d_name, len);
					memset(objectInfo, 0,
						sizeof(TEE_ObjectInfo));
					goto out;
				}
				if (ret != TEE_SUCCESS)
					goto out;
				memcpy(objectInfo, &info,
					sizeof(TEE_ObjectInfo));
			}
		}

		*objectIDLen = len;
		memcpy(objectID, dent->d_name, len);
		ret = TEE_SUCCESS;
		goto out;
	}

out:
	if (fd >= 0)
		close(fd);
	object_unlock();
	if (ret != TEE_SUCCESS &&
		ret != TEE_ERROR_ITEM_NOT_FOUND &&
		ret != TEE_ERROR_CORRUPT_OBJECT &&
		ret != TEE_ERROR_STORAGE_NOT_AVAILABLE) {
		TEE_FreePersistentObjectEnumerator(objectEnumerator);
		TEE_Panic(ret);
	}
	return ret;
}

TEE_Result TEE_ReadObjectData(TEE_ObjectHandle object,
	void *buffer, size_t size, uint32_t *count)
{
	ssize_t rd_bytes = 0;
	size_t to_read = 0;
	uint64_t off = 0;
	struct tee_object *obj = NULL;
	TEE_Result ret = TEE_ERROR_GENERIC;

	object_lock();

	obj = object_of(object);
	if (!obj) {
		ret = EBADF;
		goto out;
	}

	if ((!buffer) || (!count)) {
		ret = EFAULT;
		goto out;
	}

	if (!(obj->info.handleFlags & TEE_HANDLE_FLAG_PERSISTENT)) {
		ret = EFTYPE;
		goto out;
	}

	if (!(obj->info.handleFlags & TEE_DATA_FLAG_ACCESS_READ)) {
		ret = EACCES;
		goto out;
	}

	if (size == 0) {
		*count = 0;
	} else if (obj->info.dataPosition >= obj->info.dataSize) {
		*count = 0;
	} else {
		to_read = obj->info.dataSize - obj->info.dataPosition;
		if (size > to_read)
			size = to_read;
		off = (uint64_t)obj->data_off + obj->info.dataPosition;
		if (off > object_off_max() ||
		    lseek(obj->fd, (off_t)off, SEEK_SET) < 0) {
			EMSG("%s seek error %d\n", obj->name, errno);
			ret = TEE_ERROR_STORAGE_NOT_AVAILABLE;
			*count = 0;
			goto out;
		}
		rd_bytes = read(obj->fd, buffer, size);
		if (rd_bytes < 0) {
			EMSG("%s read error %d\n", obj->name, errno);
			if (errno == EBADMSG)
				ret = TEE_ERROR_CORRUPT_OBJECT;
			else
				ret = TEE_ERROR_STORAGE_NOT_AVAILABLE;
			*count = 0;
			goto out;
		}
		*count = rd_bytes;
		obj->info.dataPosition += rd_bytes;
	}

	ret = TEE_SUCCESS;

out:
	if (ret == TEE_ERROR_CORRUPT_OBJECT) {
		object_remove_persistent(obj);
		__TEE_CloseObject(obj);
	}
	object_unlock();

	if (ret != TEE_SUCCESS &&
		ret != TEE_ERROR_CORRUPT_OBJECT &&
		ret != TEE_ERROR_STORAGE_NOT_AVAILABLE)
		TEE_Panic(ret);
	return ret;
}

TEE_Result TEE_WriteObjectData(TEE_ObjectHandle object,
	void *buffer, size_t size)
{
	char *backup = NULL;
	size_t backup_len = 0;
	uint64_t pos = 0, old_size = 0;
	off_t old_data_off = 0;
	bool corrupt = false;
	int saved_errno = 0;
	struct tee_object *obj = NULL;
	TEE_Result ret = TEE_ERROR_GENERIC;

	if (!buffer)
		TEE_Panic(EFAULT);

	object_lock();

	obj = object_of(object);
	if (!obj) {
		ret = EBADF;
		goto out;
	}

	if (!(obj->info.handleFlags & TEE_DATA_FLAG_ACCESS_WRITE)) {
		ret = EACCES;
		goto out;
	}

	if (!(obj->info.handleFlags & TEE_HANDLE_FLAG_PERSISTENT)) {
		ret = EFTYPE;
		goto out;
	}

	pos = obj->info.dataPosition;
	old_size = obj->info.dataSize;
	if (size > TEE_DATA_MAX_POSITION ||
	    pos > TEE_DATA_MAX_POSITION - size) {
		ret = TEE_ERROR_OVERFLOW;
		goto out;
	}

	if (size == 0) {
		ret = TEE_SUCCESS;
		goto out;
	}

	old_data_off = obj->data_off;
	if ((uint64_t)old_data_off + pos > object_off_max() ||
	    size > object_off_max() - (uint64_t)old_data_off - pos) {
		ret = TEE_ERROR_OVERFLOW;
		goto out;
	}

	if (pos < old_size) {
		backup_len = size;
		if (backup_len > old_size - pos)
			backup_len = old_size - pos;
		backup = TEE_Malloc(backup_len, 0);
		if (!backup) {
			ret = TEE_ERROR_OUT_OF_MEMORY;
			goto out;
		}
		if (persist_rw(obj->fd, backup, backup_len,
				old_data_off + pos, false) < 0) {
			ret = TEE_ERROR_STORAGE_NOT_AVAILABLE;
			goto out;
		}
	}

	if (persist_rw(obj->fd, buffer, size, old_data_off + pos,
			true) < 0) {
		saved_errno = errno;
		if (backup_len != 0 &&
		    persist_rw(obj->fd, backup, backup_len,
				old_data_off + pos, true) < 0)
			corrupt = true;
		if (ftruncate(obj->fd,
				old_data_off + (off_t)old_size) != 0)
			corrupt = true;
		if (corrupt) {
			ret = TEE_ERROR_CORRUPT_OBJECT;
			object_remove_persistent(obj);
		} else {
			errno = saved_errno;
			ret = persist_write_error();
		}
		goto out;
	}

	obj->info.dataPosition = pos + size;
	if (obj->info.dataPosition > obj->info.dataSize)
		obj->info.dataSize = obj->info.dataPosition;
	ret = TEE_SUCCESS;

out:
	mbedcrypto_zeroize(backup, backup_len);
	TEE_Free(backup);
	if (corrupt)
		__TEE_CloseObject(obj);
	object_unlock();
	if (ret != TEE_SUCCESS &&
		ret != TEE_ERROR_STORAGE_NO_SPACE &&
		ret != TEE_ERROR_OVERFLOW &&
		ret != TEE_ERROR_OUT_OF_MEMORY &&
		ret != TEE_ERROR_CORRUPT_OBJECT &&
		ret != TEE_ERROR_STORAGE_NOT_AVAILABLE)
		TEE_Panic(ret);
	return ret;
}

TEE_Result TEE_TruncateObjectData(
	TEE_ObjectHandle object, size_t size)
{
	struct tee_object *obj = NULL;
	TEE_Result ret = TEE_ERROR_GENERIC;

	object_lock();

	obj = object_of(object);
	if (!obj) {
		ret = EBADF;
		goto out;
	}

	if (!(obj->info.handleFlags & TEE_DATA_FLAG_ACCESS_WRITE)) {
		ret = EACCES;
		goto out;
	}

	if (!(obj->info.handleFlags & TEE_HANDLE_FLAG_PERSISTENT)) {
		ret = EFTYPE;
		goto out;
	}

	if (size > TEE_DATA_MAX_POSITION ||
	    (uint64_t)obj->data_off + size > object_off_max()) {
		ret = TEE_ERROR_OVERFLOW;
		goto out;
	}

	ret = ftruncate(obj->fd, obj->data_off + (off_t)size);
	if (ret != 0) {
		ret = persist_write_error();
		goto out;
	}

	obj->info.dataSize = size;
	ret = TEE_SUCCESS;

out:
	object_unlock();
	if (ret != TEE_SUCCESS &&
		ret != TEE_ERROR_OVERFLOW &&
		ret != TEE_ERROR_STORAGE_NO_SPACE &&
		ret != TEE_ERROR_CORRUPT_OBJECT &&
		ret != TEE_ERROR_STORAGE_NOT_AVAILABLE)
		TEE_Panic(ret);
	return ret;
}

TEE_Result TEE_SeekObjectData(TEE_ObjectHandle object,
	intmax_t offset, TEE_Whence whence)
{
	int64_t newpos = 0;
	TEE_Result ret = TEE_ERROR_GENERIC;
	struct tee_object *obj = NULL;

	object_lock();

	obj = object_of(object);
	if (!obj) {
		ret = EBADF;
		goto out;
	}

	if (!(obj->info.handleFlags & TEE_HANDLE_FLAG_PERSISTENT)) {
		ret = EFTYPE;
		goto out;
	}

	switch (whence) {
	case TEE_DATA_SEEK_SET:
		newpos = offset;
		break;
	case TEE_DATA_SEEK_CUR:
		if (offset > (intmax_t)TEE_DATA_MAX_POSITION)
			goto overflow;
		newpos = (int64_t)obj->info.dataPosition + offset;
		break;
	case TEE_DATA_SEEK_END:
		if (offset > (intmax_t)TEE_DATA_MAX_POSITION)
			goto overflow;
		newpos = (int64_t)obj->info.dataSize + offset;
		break;
	default:
		goto out;
	}

	if (newpos < 0)
		newpos = 0;
	if ((uint64_t)newpos > TEE_DATA_MAX_POSITION)
		goto overflow;
	obj->info.dataPosition = newpos;
	ret = TEE_SUCCESS;
	goto out;

overflow:
	ret = TEE_ERROR_OVERFLOW;
out:
	object_unlock();
	if (ret != TEE_SUCCESS &&
		ret != TEE_ERROR_OVERFLOW &&
		ret != TEE_ERROR_CORRUPT_OBJECT &&
		ret != TEE_ERROR_STORAGE_NOT_AVAILABLE)
		TEE_Panic(ret);
	return ret;
}
