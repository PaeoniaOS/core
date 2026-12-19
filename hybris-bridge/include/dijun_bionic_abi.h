/* SPDX-License-Identifier: Apache-2.0 */
#ifndef DIJUN_BIONIC_ABI_H
#define DIJUN_BIONIC_ABI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Compiler-verified NDK API 35 (AArch64 Bionic) exact struct layouts & sizes */

typedef struct bionic_sem {
    uint32_t          magic;
    uint32_t          count;
    uint32_t          waiters;
    uint32_t          flags;
} bionic_sem_t;
_Static_assert(sizeof(bionic_sem_t) == 16, "Bionic AArch64 sem_t must be 16B");

typedef struct bionic_sigset {
    uint64_t sig;
} bionic_sigset_t;
_Static_assert(sizeof(bionic_sigset_t) == 8, "Bionic AArch64 sigset_t must be 8B");

/* Verified via NDK r30 aarch64-linux-android35-clang: sa_flags=0, sa_handler=8, sa_mask=16, sa_restorer=24 */
typedef struct bionic_sigaction {
    int32_t sa_flags;
    int32_t _pad0;
    union {
        void (*b_handler)(int);
        void (*b_sigaction)(int, void *, void *);
    };
    bionic_sigset_t sa_mask;
    void (*sa_restorer)(void);
} bionic_sigaction_t;
_Static_assert(sizeof(bionic_sigaction_t) == 32, "Bionic AArch64 struct sigaction must be 32B");

typedef struct bionic_pthread_mutex {
    uint8_t opaque[40];
} bionic_pthread_mutex_t;
_Static_assert(sizeof(bionic_pthread_mutex_t) == 40, "Bionic pthread_mutex_t 40B");

typedef int64_t bionic_pthread_mutexattr_t;
_Static_assert(sizeof(bionic_pthread_mutexattr_t) == 8, "Bionic pthread_mutexattr_t 8B");

typedef struct bionic_pthread_cond {
    uint8_t opaque[48];
} bionic_pthread_cond_t;
_Static_assert(sizeof(bionic_pthread_cond_t) == 48, "Bionic pthread_cond_t 48B");

typedef int64_t bionic_pthread_condattr_t;
_Static_assert(sizeof(bionic_pthread_condattr_t) == 8, "Bionic pthread_condattr_t 8B");

typedef struct bionic_pthread_rwlock {
    uint8_t opaque[56];
} bionic_pthread_rwlock_t;
_Static_assert(sizeof(bionic_pthread_rwlock_t) == 56, "Bionic pthread_rwlock_t 56B");

typedef struct bionic_pthread_rwlockattr {
    uint8_t opaque[8];
} bionic_pthread_rwlockattr_t;
_Static_assert(sizeof(bionic_pthread_rwlockattr_t) == 8, "Bionic pthread_rwlockattr_t 8B");

typedef struct bionic_pthread_attr {
    uint32_t flags;
    uint32_t _pad0;
    void    *stack_base;
    size_t   stack_size;
    size_t   guard_size;
    int32_t  sched_policy;
    int32_t  sched_priority;
    uint8_t  reserved[16];
} bionic_pthread_attr_t;
_Static_assert(sizeof(bionic_pthread_attr_t) == 56, "Bionic pthread_attr_t 56B");

/* Compiler-verified NDK API 35 (AArch64 Bionic) vs OHOS musl divergent structs:
 *   struct rusage:      Bionic=144B vs OHOS musl=272B (+128B __reserved[16] -> stack smash!)
 *   struct sched_param: Bionic=4B   vs OHOS musl=48B
 *   struct addrinfo:    Bionic ai_canonname@24, ai_addr@32 vs OHOS musl ai_addr@24, ai_canonname@32 */
typedef struct bionic_rusage {
    uint8_t opaque[144];
} bionic_rusage_t;
_Static_assert(sizeof(bionic_rusage_t) == 144, "Bionic AArch64 struct rusage must be 144B");

typedef struct bionic_sched_param {
    int32_t sched_priority;
} bionic_sched_param_t;
_Static_assert(sizeof(bionic_sched_param_t) == 4, "Bionic AArch64 struct sched_param must be 4B");

typedef struct bionic_addrinfo {
    int                     ai_flags;
    int                     ai_family;
    int                     ai_socktype;
    int                     ai_protocol;
    uint32_t                ai_addrlen;
    uint32_t                _pad0;
    char                   *ai_canonname;
    void                   *ai_addr;
    struct bionic_addrinfo *ai_next;
} bionic_addrinfo_t;
_Static_assert(sizeof(bionic_addrinfo_t) == 48, "Bionic AArch64 struct addrinfo must be 48B");
_Static_assert(offsetof(bionic_addrinfo_t, ai_canonname) == 24, "Bionic ai_canonname @ 24");
_Static_assert(offsetof(bionic_addrinfo_t, ai_addr) == 32, "Bionic ai_addr @ 32");
_Static_assert(offsetof(bionic_addrinfo_t, ai_next) == 40, "Bionic ai_next @ 40");

typedef struct bionic_native_handle {
    int version; /* sizeof(bionic_native_handle_t) == 12 */
    int numFds;
    int numInts;
    int data[0];
} bionic_native_handle_t;
_Static_assert(sizeof(bionic_native_handle_t) == 12, "native_handle_t header 12B");

typedef struct bionic_android_native_base {
    int       magic;
    int       version;
    uintptr_t reserved[4];
    void    (*incRef)(struct bionic_android_native_base *base);
    void    (*decRef)(struct bionic_android_native_base *base);
} bionic_android_native_base_t;
_Static_assert(offsetof(bionic_android_native_base_t, incRef) == 0x28, "incRef offset");
_Static_assert(offsetof(bionic_android_native_base_t, decRef) == 0x30, "decRef offset");

#define BIONIC_NATIVE_WINDOW_MAGIC 0x5f77696e /* '_win' */
#define BIONIC_NATIVE_BUFFER_MAGIC 0x5f626672 /* '_bfr' */

typedef struct bionic_AHardwareBuffer_Desc {
    uint32_t width;
    uint32_t height;
    uint32_t layers;
    uint32_t format;
    uint64_t usage;
    uint32_t stride;
    uint32_t rfu0;
    uint64_t rfu1;
} bionic_AHardwareBuffer_Desc_t;

typedef struct bionic_AHardwareBuffer bionic_AHardwareBuffer_t;
typedef struct bionic_ANativeWindow bionic_ANativeWindow_t;
typedef struct bionic_ANativeWindowBuffer bionic_ANativeWindowBuffer_t;

/* AHardwareBuffer_Format values */
enum bionic_ahb_format {
    BIONIC_AHB_FMT_R8G8B8A8_UNORM = 1,
    BIONIC_AHB_FMT_R8G8B8X8_UNORM = 2,
    BIONIC_AHB_FMT_R8G8B8_UNORM   = 3,
    BIONIC_AHB_FMT_R5G6B5_UNORM   = 4,
    BIONIC_AHB_FMT_B8G8R8A8_UNORM = 5,
    BIONIC_AHB_FMT_R16G16B16A16_F = 0x16,
    BIONIC_AHB_FMT_BLOB           = 0x21,
    BIONIC_AHB_FMT_Y8Cb8Cr8_420   = 0x23,
    BIONIC_AHB_FMT_R10G10B10A2    = 0x2b,
    BIONIC_AHB_FMT_R8_UNORM       = 0x38,
    BIONIC_AHB_FMT_YCbCr_P010     = 0x36,
    BIONIC_AHB_FMT_YCrCb_420_SP   = 0x11, /* HAL_PIXEL_FORMAT_YCrCb_420_SP */
    BIONIC_AHB_FMT_YV12           = 0x32315659 /* HAL_PIXEL_FORMAT_YV12 */
};

/* AHardwareBuffer_UsageFlags */
#define BIONIC_AHB_USAGE_CPU_READ_NEVER   0ULL
#define BIONIC_AHB_USAGE_CPU_READ_RARELY  (2ULL << 0)
#define BIONIC_AHB_USAGE_CPU_READ_OFTEN   (3ULL << 0)
#define BIONIC_AHB_USAGE_CPU_READ_MASK    0xfULL
#define BIONIC_AHB_USAGE_CPU_WRITE_RARELY (2ULL << 4)
#define BIONIC_AHB_USAGE_CPU_WRITE_OFTEN  (3ULL << 4)
#define BIONIC_AHB_USAGE_CPU_WRITE_MASK   0xf0ULL
#define BIONIC_AHB_USAGE_GPU_SAMPLED      (1ULL << 8)
#define BIONIC_AHB_USAGE_GPU_FRAMEBUFFER  (1ULL << 9)
#define BIONIC_AHB_USAGE_COMPOSER_OVERLAY (1ULL << 11)
#define BIONIC_AHB_USAGE_PROTECTED        (1ULL << 14)
#define BIONIC_AHB_USAGE_VIDEO_ENCODE     (1ULL << 16)

/* AOSP VNDK ANativeWindow_query enums (verified in libGLES_mali.so) */
#define BIONIC_NW_WIDTH                        0
#define BIONIC_NW_HEIGHT                       1
#define BIONIC_NW_FORMAT                       2
#define BIONIC_NW_MIN_UNDEQUEUED_BUFFERS       3
#define BIONIC_NW_QUEUES_TO_WINDOW_COMPOSER    4
#define BIONIC_NW_CONCRETE_TYPE                5
#define BIONIC_NW_DEFAULT_WIDTH                6
#define BIONIC_NW_DEFAULT_HEIGHT               7
#define BIONIC_NW_TRANSFORM_HINT               8
#define BIONIC_NW_CONSUMER_RUNNING_BEHIND      9
#define BIONIC_NW_DEFAULT_DATASPACE            12
#define BIONIC_NW_MAX_BUFFER_COUNT             21
#define BIONIC_NW_MIN_SWAP_INTERVAL            0x10000
#define BIONIC_NW_MAX_SWAP_INTERVAL            0x10001
#define BIONIC_NW_XDPI_F                       0x10002
#define BIONIC_NW_YDPI_F                       0x10003
#define BIONIC_NW_REFRESH_RATE_F               0x10002
#define BIONIC_NW_MIN_PRESENT_DURATION_F       0x10003

/* Android hwvulkan.h HAL structs verified against libGLES_mali.so HMI @ 0x2a80018 */
#define BIONIC_HWVULKAN_MODULE_TAG  0x48574d54U /* "HWMT" */
#define BIONIC_HWVULKAN_DEVICE_0    "vk0"

typedef struct bionic_hw_module_methods {
    int (*open)(const void *module, const char *id, void **device);
} bionic_hw_module_methods_t;

typedef struct bionic_hwvulkan_module {
    uint32_t tag;
    uint16_t module_api_version;
    uint16_t hal_api_version;
    const char *id;
    const char *name;
    const char *author;
    bionic_hw_module_methods_t *methods;
    void *dso;
    uint64_t reserved[24];
} bionic_hwvulkan_module_t;

typedef struct bionic_hw_device {
    uint32_t tag;
    uint32_t version;
    void    *module;
    uintptr_t reserved[12];
    int    (*close)(struct bionic_hw_device *device);
} bionic_hw_device_t;
_Static_assert(sizeof(bionic_hw_device_t) == 0x78, "hw_device_t size before vk procs");

typedef struct bionic_hwvulkan_device {
    bionic_hw_device_t common;
    int (*EnumerateInstanceExtensionProperties)(const char *layer, uint32_t *count, void *props);
    int (*CreateInstance)(const void *pCreateInfo, const void *pAllocator, void **pInstance);
    void *(*GetInstanceProcAddr)(void *instance, const char *pName);
} bionic_hwvulkan_device_t;
_Static_assert(offsetof(bionic_hwvulkan_device_t, common) + offsetof(bionic_hw_device_t, close) == 0x70, "hwvulkan close @ 0x70");
_Static_assert(offsetof(bionic_hwvulkan_device_t, EnumerateInstanceExtensionProperties) == 0x78, "EnumInstExt @ 0x78");
_Static_assert(offsetof(bionic_hwvulkan_device_t, CreateInstance) == 0x80, "CreateInstance @ 0x80");
_Static_assert(offsetof(bionic_hwvulkan_device_t, GetInstanceProcAddr) == 0x88, "GetInstanceProcAddr @ 0x88");

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_BIONIC_ABI_H */
