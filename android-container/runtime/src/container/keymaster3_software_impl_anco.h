/* SPDX-License-Identifier: Apache-2.0 */
#ifndef DIJUN_KEYMASTER3_SOFTWARE_IMPL_ANCO_H
#define DIJUN_KEYMASTER3_SOFTWARE_IMPL_ANCO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Stock AOSP libkeymaster3device.so + libpuresoftkeymasterdevice.so symbols
 * (verified by disassembly of donor .130 anco_hmos_b.img):
 *
 * Why we construct PureSoftKeymasterContext + AndroidKeymaster3Device(ctx, SOFTWARE)
 * directly instead of calling keymaster::ng::CreateKeymasterDevice():
 *   1. Stock android.hardware.keymaster@3.0-impl.so fails on XRING O1 because
 *      Kirin "keystore_anco" TEE HAL is absent and ro.tee.anco.hwkeymaster.enbale
 *      is bridged true from host keymaster.para -> crash loop every 1s.
 *   2. Stock CreateKeymasterDevice() -> AndroidKeymaster3Device() calls
 *      GetVendorPatchlevel() -> WaitForPropertyCreation("ro.vendor.build.security_patch",
 *      INT64_MAX), which HANGS FOREVER because donor .130 anco_hmos never sets
 *      ro.vendor.build.security_patch.
 *   3. Constructing PureSoftKeymasterContext(KEYMASTER_3, SOFTWARE), populating
 *      OS/vendor/boot patchlevels via NON-BLOCKING __system_property_get(), and
 *      passing it to AndroidKeymaster3Device(KeymasterContext*, SOFTWARE) avoids
 *      both the Kirin crash loop AND the infinite property-wait hang, while
 *      preserving 100% genuine AOSP BoringSSL crypto, honest SecurityLevel::SOFTWARE
 *      (isSecure=false, zero TEE/StrongBox/Keybox forgery), and stock host
 *      virt_keymaster_broker UDS root-key wrapping.
 */
#define DIJUN_KM3_DEFAULT_INSTANCE "default"
#define DIJUN_KM3_DEVICE_LIB_PRIMARY "libkeymaster3device.so"
#define DIJUN_KM3_DEVICE_LIB_FALLBACK "/vendor/lib64/libkeymaster3device.so"
#define DIJUN_KM3_PURESOFT_LIB_PRIMARY "libpuresoftkeymasterdevice.so"
#define DIJUN_KM3_PURESOFT_LIB_FALLBACK "/vendor/lib64/libpuresoftkeymasterdevice.so"

#define DIJUN_KM3_DEV_CTOR_SYM \
    "_ZN9keymaster2ng23AndroidKeymaster3DeviceC1EPNS_16KeymasterContextENS0_24KeymasterHardwareProfileE"
#define DIJUN_KM3_CTX_CTOR_SYM \
    "_ZN9keymaster24PureSoftKeymasterContextC1ENS_9KmVersionE26keymaster_security_level_t"
#define DIJUN_KM3_CTX_DTOR_SYM \
    "_ZN9keymaster24PureSoftKeymasterContextD1Ev"
#define DIJUN_KM3_CTX_SET_SYS_VER_SYM \
    "_ZN9keymaster24PureSoftKeymasterContext16SetSystemVersionEjj"
#define DIJUN_KM3_CTX_SET_VENDOR_PL_SYM \
    "_ZN9keymaster24PureSoftKeymasterContext19SetVendorPatchlevelEj"
#define DIJUN_KM3_CTX_SET_BOOT_PL_SYM \
    "_ZN9keymaster24PureSoftKeymasterContext17SetBootPatchlevelEj"
#define DIJUN_KM3_OP_NEW_NOTHROW_SYM "_ZnwmRKSt9nothrow_t"
#define DIJUN_KM3_STD_NOTHROW_SYM "_ZSt7nothrow"
#define DIJUN_KM3_OP_NEW_SYM "_Znwm"
#define DIJUN_KM3_OP_DEL_SYM "_ZdlPv"

/* Exact object sizes verified in .130 libkeymaster3device.so:0x1c084 & 0x19648 */
#define DIJUN_KM3_DEVICE_OBJ_SIZE ((size_t)0x28)
#define DIJUN_KM3_PURESOFT_CTX_OBJ_SIZE ((size_t)0x178)

/* AOSP KmVersion::KEYMASTER_3 == 30, KM_SECURITY_LEVEL_SOFTWARE == 0, Profile::SOFTWARE == 0 */
#define DIJUN_KM_VERSION_3 30
#define DIJUN_SECURITY_LEVEL_SOFTWARE 0
#define DIJUN_KM3_PROFILE_SOFTWARE 0

/* Android 16 Keystore2 / libkm_compat version constants */
#define DIJUN_KM3_COMPAT_VERSION_NUMBER 30
#define DIJUN_KEYSTORE2_MIN_MODULE_HASH_VERSION 400
#define DIJUN_KM_ERR_UNIMPLEMENTED (-100)

/* Non-blocking Android 16 fallback defaults when props are unavailable */
#define DIJUN_KM3_DEFAULT_OS_VERSION 160000u
#define DIJUN_KM3_DEFAULT_OS_PATCHLEVEL 202506u
#define DIJUN_KM3_DEFAULT_VENDOR_PATCHLEVEL 20250605u
#define DIJUN_KM3_DEFAULT_BOOT_PATCHLEVEL 20250601u

/*
 * Standard HIDL 3.0 passthrough entry point invoked by
 * /vendor/bin/hw/android.hardware.keymaster@3.0-service via libhidlbase.
 */
void *HIDL_FETCH_IKeymasterDevice(const char *name);

/* Pure parsers exposed for direct unit testing under DIJUN_KM3_TEST_HOOKS */
#ifdef DIJUN_KM3_TEST_HOOKS
typedef void *(*dijun_km3_dlopen_fn)(const char *filename, int flags);
typedef void *(*dijun_km3_dlsym_fn)(void *handle, const char *symbol);
typedef int (*dijun_km3_dlclose_fn)(void *handle);
typedef const char *(*dijun_km3_dlerror_fn)(void);
typedef int (*dijun_km3_prop_get_fn)(const char *key, char *value_out);
typedef void (*dijun_km3_log_fn)(int prio, const char *tag, const char *msg);

typedef struct dijun_km3_ops {
    dijun_km3_dlopen_fn dlopen_fn;
    dijun_km3_dlsym_fn dlsym_fn;
    dijun_km3_dlclose_fn dlclose_fn;
    dijun_km3_dlerror_fn dlerror_fn;
    dijun_km3_prop_get_fn prop_get_fn;
    dijun_km3_log_fn log_fn;
    const char *device_lib_primary;
    const char *device_lib_fallback;
    const char *puresoft_lib_primary;
    const char *puresoft_lib_fallback;
} dijun_km3_ops_t;

void dijun_km3_test_set_ops(const dijun_km3_ops_t *ops);
void dijun_km3_test_reset(void);
uint32_t dijun_km3_parse_os_version(const char *s);
uint32_t dijun_km3_parse_patchlevel_ym(const char *s);
uint32_t dijun_km3_parse_patchlevel_ymd(const char *s);
bool dijun_km3_compat_skips_module_hash_gate(int32_t keymint_version,
                                             int32_t security_level,
                                             int32_t set_additional_info_err);
#endif

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_KEYMASTER3_SOFTWARE_IMPL_ANCO_H */
