/* SPDX-License-Identifier: Apache-2.0 */
#define _GNU_SOURCE
#include "dijun_gpu_router.h"
#include "dijun_mali_trace.h"

#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef void *VkInstance;
typedef void *VkPhysicalDevice;
typedef void *VkDevice;
typedef int32_t VkResult;
typedef void *(*PFN_vkVoidFunction)(void);

#define VK_SUCCESS                      0
#define VK_INCOMPLETE                   5
#define VK_ERROR_EXTENSION_NOT_PRESENT -7

#define TEST_VK_STYPE_PD_FEATURES2                  1000059000
#define TEST_VK_STYPE_PD_PROPS2                     1000059001
#define TEST_VK_STYPE_PD_ACCEL_STRUCT_FEATURES_KHR  1000150013
#define TEST_VK_STYPE_PD_ACCEL_STRUCT_PROPS_KHR     1000150014
#define TEST_VK_STYPE_PD_RAY_QUERY_FEATURES_KHR     1000348013
#define TEST_VK_STYPE_PD_DESC_BUF_PROPS_EXT         1000316000
#define TEST_VK_STYPE_PD_DUMMY_OTHER                1000999001

typedef struct vk_ext_prop {
    char     extensionName[256];
    uint32_t specVersion;
} vk_ext_prop_t;

typedef struct vk_device_create_info {
    int32_t            sType;
    const void        *pNext;
    uint32_t           flags;
    uint32_t           queueCreateInfoCount;
    const void        *pQueueCreateInfos;
    uint32_t           enabledLayerCount;
    const char *const *ppEnabledLayerNames;
    uint32_t           enabledExtensionCount;
    const char *const *ppEnabledExtensionNames;
    const void        *pEnabledFeatures;
} vk_device_create_info_t;

typedef struct test_vk_struct_hdr {
    int32_t sType;
    void   *pNext;
} test_vk_struct_hdr_t;

typedef struct test_vk_pd_features2 {
    int32_t  sType;
    void    *pNext;
    uint32_t dummy_core_feature;
} test_vk_pd_features2_t;

typedef struct test_vk_as_features_khr {
    int32_t  sType;
    void    *pNext;
    uint32_t accelerationStructure;
    uint32_t accelerationStructureCaptureReplay;
    uint32_t accelerationStructureIndirectBuild;
    uint32_t accelerationStructureHostCommands;
    uint32_t descriptorBindingAccelerationStructureUpdateAfterBind;
} test_vk_as_features_khr_t;

typedef struct test_vk_rq_features_khr {
    int32_t  sType;
    void    *pNext;
    uint32_t rayQuery;
} test_vk_rq_features_khr_t;

typedef struct test_vk_dummy_other_features {
    int32_t  sType;
    void    *pNext;
    uint32_t keep_me_true;
} test_vk_dummy_other_features_t;

typedef struct test_vk_pd_props2 {
    int32_t  sType;
    void    *pNext;
    uint32_t dummy_vendor_id;
} test_vk_pd_props2_t;

typedef struct test_vk_as_props_khr {
    int32_t  sType;
    void    *pNext;
    uint64_t maxGeometryCount;
    uint64_t maxInstanceCount;
    uint64_t maxPrimitiveCount;
    uint32_t maxPerStageDescriptorAccelerationStructures;
    uint32_t maxPerStageDescriptorUpdateAfterBindAccelerationStructures;
    uint32_t maxDescriptorSetAccelerationStructures;
    uint32_t maxDescriptorSetUpdateAfterBindAccelerationStructures;
    uint32_t minAccelerationStructureScratchOffsetAlignment;
} test_vk_as_props_khr_t;

typedef struct test_vk_desc_buf_props_ext {
    int32_t  sType;
    void    *pNext;
    uint32_t combinedImageSamplerDescriptorSingleArray;
    uint32_t bufferlessPushDescriptors;
    uint32_t allowSamplerImageViewPostSubmitCreation;
    uint64_t descriptorBufferOffsetAlignment;
    uint32_t maxDescriptorBufferBindings;
    uint32_t maxResourceDescriptorBufferBindings;
    uint32_t maxSamplerDescriptorBufferBindings;
    uint32_t maxEmbeddedImmutableSamplerBindings;
    uint32_t maxEmbeddedImmutableSamplers;
    size_t   bufferCaptureReplayDescriptorDataSize;
    size_t   imageCaptureReplayDescriptorDataSize;
    size_t   imageViewCaptureReplayDescriptorDataSize;
    size_t   samplerCaptureReplayDescriptorDataSize;
    size_t   accelerationStructureCaptureReplayDescriptorDataSize;
    size_t   samplerDescriptorSize;
    size_t   combinedImageSamplerDescriptorSize;
    size_t   sampledImageDescriptorSize;
    size_t   storageImageDescriptorSize;
    size_t   uniformTexelBufferDescriptorSize;
    size_t   robustUniformTexelBufferDescriptorSize;
    size_t   storageTexelBufferDescriptorSize;
    size_t   robustStorageTexelBufferDescriptorSize;
    size_t   uniformBufferDescriptorSize;
    size_t   robustUniformBufferDescriptorSize;
    size_t   storageBufferDescriptorSize;
    size_t   robustStorageBufferDescriptorSize;
    size_t   inputAttachmentDescriptorSize;
    size_t   accelerationStructureDescriptorSize;
    uint64_t maxSamplerDescriptorBufferRange;
    uint64_t maxResourceDescriptorBufferRange;
    uint64_t samplerDescriptorBufferAddressSpaceSize;
    uint64_t resourceDescriptorBufferAddressSpaceSize;
    uint64_t descriptorBufferAddressSpaceSize;
} test_vk_desc_buf_props_ext_t;

extern PFN_vkVoidFunction vk_icdGetInstanceProcAddr(VkInstance instance, const char *pName);
extern PFN_vkVoidFunction vk_icdGetPhysicalDeviceProcAddr(VkInstance instance, const char *pName);
extern void dijun_vk_test_bind_panvk_fallback(
    PFN_vkVoidFunction (*fb_gipa)(VkInstance, const char *),
    int32_t (*nw_opt_hook)(void *window, int code, ...));
extern void dijun_vk_test_bind_panvk_gppa(
    PFN_vkVoidFunction (*fb_gppa)(VkInstance, const char *));
extern void dijun_vk_test_bind_mock_backend(
    VkResult (*mock_create_dev)(VkPhysicalDevice, const void *, const void *, VkDevice *),
    PFN_vkVoidFunction (*mock_gdpa)(VkDevice, const char *));

static int g_mock_panvk_has_rtuv2 = 1;
static int g_mock_panvk_create_dev_calls = 0;
#ifndef DIJUN_G2_NO_HILOG_MOCK
static int g_mock_mali_create_dev_calls = 0;
#endif
static VkResult g_mock_panvk_create_dev_rc = VK_SUCCESS;

#ifndef DIJUN_G2_NO_HILOG_MOCK
static pthread_mutex_t g_hilog_mu = PTHREAD_MUTEX_INITIALIZER;
static int g_hilog_calls = 0;
static int g_hilog_last_type = -1;
static int g_hilog_last_level = -1;
static unsigned int g_hilog_last_domain = 0U;
static char g_hilog_last_tag[64];
static char g_hilog_last_msg[512];

int HiLogPrint(int type, int level, unsigned int domain, const char *tag, const char *fmt, ...) {
    char tmp[512];
    va_list ap;
    va_start(ap, fmt);
    if (fmt && strcmp(fmt, "%{public}s") == 0) {
        const char *s = va_arg(ap, const char *);
        snprintf(tmp, sizeof(tmp), "%s", s ? s : "");
    } else {
        vsnprintf(tmp, sizeof(tmp), fmt ? fmt : "", ap);
    }
    va_end(ap);
    pthread_mutex_lock(&g_hilog_mu);
    g_hilog_calls++;
    g_hilog_last_type = type;
    g_hilog_last_level = level;
    g_hilog_last_domain = domain;
    snprintf(g_hilog_last_tag, sizeof(g_hilog_last_tag), "%s", tag ? tag : "");
    snprintf(g_hilog_last_msg, sizeof(g_hilog_last_msg), "%s", tmp);
    pthread_mutex_unlock(&g_hilog_mu);
    return 0;
}
#endif

static void *mock_rt_create_as_stub(void) { return NULL; }
static void *mock_rt_build_as_stub(void) { return NULL; }
static void *mock_rt_deferred_op_stub(void) { return NULL; }
static void *mock_normal_vk_stub(void) { return NULL; }

static VkResult mock_panvk_enum_dev_ext(VkPhysicalDevice pd, const char *layer,
                                        uint32_t *count, vk_ext_prop_t *props) {
    (void)pd;
    (void)layer;
    static const char *const k_base[] = {
        "VK_KHR_swapchain",
        "VK_KHR_dynamic_rendering_local_read",
    };
    static const char *const k_rt[] = {
        "VK_KHR_deferred_host_operations",
        "VK_KHR_acceleration_structure",
        "VK_KHR_ray_query",
    };
    const uint32_t total = (uint32_t)(sizeof(k_base) / sizeof(k_base[0])) +
                           (g_mock_panvk_has_rtuv2 ? (uint32_t)(sizeof(k_rt) / sizeof(k_rt[0])) : 0U);
    if (!props) {
        *count = total;
        return VK_SUCCESS;
    }
    uint32_t cap = *count;
    uint32_t w = 0U;
    for (uint32_t i = 0U; i < 2U && w < cap; ++i) {
        memset(&props[w], 0, sizeof(props[w]));
        snprintf(props[w].extensionName, sizeof(props[w].extensionName), "%s", k_base[i]);
        props[w].specVersion = 1U;
        w++;
    }
    if (g_mock_panvk_has_rtuv2) {
        for (uint32_t i = 0U; i < 3U && w < cap; ++i) {
            memset(&props[w], 0, sizeof(props[w]));
            snprintf(props[w].extensionName, sizeof(props[w].extensionName), "%s", k_rt[i]);
            props[w].specVersion = 1U;
            w++;
        }
    }
    *count = w;
    return (w < total) ? VK_INCOMPLETE : VK_SUCCESS;
}

static VkResult mock_panvk_create_dev(VkPhysicalDevice pd, const vk_device_create_info_t *ci,
                                      const void *alloc, VkDevice *out_dev) {
    (void)pd;
    (void)ci;
    (void)alloc;
    __atomic_fetch_add(&g_mock_panvk_create_dev_calls, 1, __ATOMIC_RELAXED);
    VkResult rc = __atomic_load_n(&g_mock_panvk_create_dev_rc, __ATOMIC_RELAXED);
    if (rc != VK_SUCCESS) {
        if (out_dev) *out_dev = NULL;
        return rc;
    }
    if (out_dev) *out_dev = (VkDevice)(uintptr_t)0x55AA0001ULL;
    return VK_SUCCESS;
}

static void mock_panvk_get_pd_feats2(VkPhysicalDevice pd, void *pFeats) {
    (void)pd;
    test_vk_pd_features2_t *f2 = (test_vk_pd_features2_t *)pFeats;
    f2->dummy_core_feature = 1U;
    test_vk_struct_hdr_t *cur = (test_vk_struct_hdr_t *)f2->pNext;
    while (cur) {
        if (cur->sType == TEST_VK_STYPE_PD_ACCEL_STRUCT_FEATURES_KHR) {
            test_vk_as_features_khr_t *as = (test_vk_as_features_khr_t *)cur;
            as->accelerationStructure = g_mock_panvk_has_rtuv2 ? 1U : 0U;
            as->accelerationStructureCaptureReplay = 0U;
            as->accelerationStructureIndirectBuild = 0U;
            as->accelerationStructureHostCommands = 0U;
            as->descriptorBindingAccelerationStructureUpdateAfterBind = g_mock_panvk_has_rtuv2 ? 1U : 0U;
        } else if (cur->sType == TEST_VK_STYPE_PD_RAY_QUERY_FEATURES_KHR) {
            test_vk_rq_features_khr_t *rq = (test_vk_rq_features_khr_t *)cur;
            rq->rayQuery = g_mock_panvk_has_rtuv2 ? 1U : 0U;
        } else if (cur->sType == TEST_VK_STYPE_PD_DUMMY_OTHER) {
            test_vk_dummy_other_features_t *ot = (test_vk_dummy_other_features_t *)cur;
            ot->keep_me_true = 1U;
        }
        cur = (test_vk_struct_hdr_t *)cur->pNext;
    }
}

static void mock_panvk_get_pd_props2(VkPhysicalDevice pd, void *pProps) {
    (void)pd;
    test_vk_pd_props2_t *p2 = (test_vk_pd_props2_t *)pProps;
    p2->dummy_vendor_id = 0x13B5U;
    test_vk_struct_hdr_t *cur = (test_vk_struct_hdr_t *)p2->pNext;
    while (cur) {
        if (cur->sType == TEST_VK_STYPE_PD_ACCEL_STRUCT_PROPS_KHR) {
            test_vk_as_props_khr_t *ap = (test_vk_as_props_khr_t *)cur;
            ap->maxGeometryCount = (1ULL << 24) - 1ULL;
            ap->maxInstanceCount = (1ULL << 24) - 1ULL;
            ap->maxPrimitiveCount = (1ULL << 29) - 1ULL;
            ap->maxPerStageDescriptorAccelerationStructures = 1048576U;
            ap->maxPerStageDescriptorUpdateAfterBindAccelerationStructures = 1048576U;
            ap->maxDescriptorSetAccelerationStructures = 1048576U;
            ap->maxDescriptorSetUpdateAfterBindAccelerationStructures = 1048576U;
            ap->minAccelerationStructureScratchOffsetAlignment = 64U;
        } else if (cur->sType == TEST_VK_STYPE_PD_DESC_BUF_PROPS_EXT) {
            test_vk_desc_buf_props_ext_t *db = (test_vk_desc_buf_props_ext_t *)cur;
            db->storageBufferDescriptorSize = 32U;
            db->accelerationStructureDescriptorSize = g_mock_panvk_has_rtuv2 ? 32U : 0U;
            db->accelerationStructureCaptureReplayDescriptorDataSize = g_mock_panvk_has_rtuv2 ? 8U : 0U;
        }
        cur = (test_vk_struct_hdr_t *)cur->pNext;
    }
}

static PFN_vkVoidFunction mock_panvk_gdpa(VkDevice dev, const char *pName) {
    (void)dev;
    if (!pName) return NULL;
    if (strcmp(pName, "vkCmdDispatch") == 0) return mock_normal_vk_stub;
    if (g_mock_panvk_has_rtuv2) {
        if (strcmp(pName, "vkCreateAccelerationStructureKHR") == 0) return mock_rt_create_as_stub;
        if (strcmp(pName, "vkCmdBuildAccelerationStructuresKHR") == 0) return mock_rt_build_as_stub;
        if (strcmp(pName, "vkCreateDeferredOperationKHR") == 0) return mock_rt_deferred_op_stub;
    }
    return NULL;
}

static PFN_vkVoidFunction mock_panvk_gipa(VkInstance inst, const char *pName) {
    (void)inst;
    if (!pName) return NULL;
    if (strcmp(pName, "vkEnumerateDeviceExtensionProperties") == 0)
        return (PFN_vkVoidFunction)(void *)mock_panvk_enum_dev_ext;
    if (strcmp(pName, "vkCreateDevice") == 0)
        return (PFN_vkVoidFunction)(void *)mock_panvk_create_dev;
    if (strcmp(pName, "vkGetDeviceProcAddr") == 0)
        return (PFN_vkVoidFunction)(void *)mock_panvk_gdpa;
    if (strcmp(pName, "vkGetPhysicalDeviceFeatures2") == 0 ||
        strcmp(pName, "vkGetPhysicalDeviceFeatures2KHR") == 0)
        return (PFN_vkVoidFunction)(void *)mock_panvk_get_pd_feats2;
    if (strcmp(pName, "vkGetPhysicalDeviceProperties2") == 0 ||
        strcmp(pName, "vkGetPhysicalDeviceProperties2KHR") == 0)
        return (PFN_vkVoidFunction)(void *)mock_panvk_get_pd_props2;
    return mock_panvk_gdpa(NULL, pName);
}

#ifndef DIJUN_G2_NO_HILOG_MOCK
static VkResult mock_mali_create_dev(VkPhysicalDevice pd, const void *ci,
                                     const void *alloc, VkDevice *out_dev) {
    (void)pd;
    (void)ci;
    (void)alloc;
    __atomic_fetch_add(&g_mock_mali_create_dev_calls, 1, __ATOMIC_RELAXED);
    if (out_dev) *out_dev = (VkDevice)(uintptr_t)0x99AA0001ULL;
    return VK_SUCCESS;
}

static PFN_vkVoidFunction mock_mali_gdpa(VkDevice dev, const char *pName) {
    (void)dev;
    if (pName && strcmp(pName, "vkCreateAccelerationStructureKHR") == 0)
        return mock_rt_create_as_stub;
    return NULL;
}
#endif

static void clear_test_envs(void) {
    unsetenv("PANVK_DEBUG");
    unsetenv("PAN_MESA_DEBUG");
    unsetenv("PANVK_ENABLE_RTUV2");
    unsetenv("PANVK_KBASE_USER_CACHE_SYNC");
    unsetenv("PANVK_KBASE_ALLOW_TRANSIENT_GPF");
    unsetenv("DIJUN_PANVK_ALLOW_AFBC");
    unsetenv("DIJUN_PANVK_RTUV2_MODE");
    unsetenv("DIJUN_GPU_ENGINE");
    unsetenv("DIJUN_GPU_FALLBACK_FLAG");
}

#ifndef DIJUN_G2_NO_HILOG_MOCK
static void test_default_mali_baseline_and_caps_policy(void) {
    clear_test_envs();

    /* Default engine baseline MUST remain Mali-Hybris with auto_fallback=0. */
    dijun_router_decision_t dec;
    dijun_router_eval("/nonexistent/gpu_engine.conf", "com.example.game", &dec);
    assert(dec.selected_engine == DIJUN_ENGINE_MALI_HYBRIS);
    assert(dec.auto_fallback_allowed == 0);

    /* Default PanVK G2-GPU caps policy: 3 overtake moves ON, RTUv2 opt-in OFF. */
    dijun_panvk_caps_policy_t pol;
    dijun_panvk_eval_caps_policy(&pol);
    assert(pol.el0_cache_sync_enabled == 1);
    assert(pol.monotonic_flush_id_enabled == 1);
    assert(pol.dvs_enabled == 1);
    assert(pol.hsr_prepass_enabled == 1);
    assert(pol.te_crc_enabled == 1);
    assert(pol.zero_regular_grow_on_gpf == 1);
    assert(pol.allow_transient_gpf == 0);
    assert(pol.allow_afbc == 0);
    assert(pol.rtuv2_mode == DIJUN_PANVK_RTUV2_PASSTHROUGH);
    assert(pol.rtuv2_opt_in_enabled == 0);
    assert(pol.rtuv2_soft_rt_requested == 0);
    assert(pol.rtuv2_wide_width_hint == 8U);

    char summary[256];
    size_t slen = dijun_panvk_format_caps_summary(&pol, summary, sizeof(summary));
    assert(slen > 0U);
    assert(strstr(summary, "el0_sync=1") != NULL);
    assert(strstr(summary, "zero_gpf=1") != NULL);
    assert(strstr(summary, "rtuv2=passthrough") != NULL);
    assert(strstr(summary, "opt_in=0") != NULL);

    /* Individual switch overrides + exact token parsing (no false substring hits). */
    setenv("PANVK_KBASE_USER_CACHE_SYNC", "0", 1);
    setenv("PANVK_DEBUG", "no_dvs,no_hsr_prepass,no_crc,rtuv2,rtuv2_wide16", 1);
    setenv("PANVK_KBASE_ALLOW_TRANSIENT_GPF", "1", 1);
    setenv("DIJUN_PANVK_ALLOW_AFBC", "1", 1);
    dijun_panvk_eval_caps_policy(&pol);
    assert(pol.el0_cache_sync_enabled == 0);
    assert(pol.dvs_enabled == 0);
    assert(pol.hsr_prepass_enabled == 0);
    assert(pol.te_crc_enabled == 0);
    assert(pol.zero_regular_grow_on_gpf == 1);
    assert(pol.allow_transient_gpf == 1);
    assert(pol.allow_afbc == 1);
    assert(pol.rtuv2_mode == DIJUN_PANVK_RTUV2_PASSTHROUGH);
    assert(pol.rtuv2_opt_in_enabled == 1);
    assert(pol.rtuv2_wide_width_hint == 16U);

    /* PAN_MESA_DEBUG=rtuv2 and PANVK_ENABLE_RTUV2=1 opt-ins */
    clear_test_envs();
    setenv("PAN_MESA_DEBUG", "rtuv2", 1);
    dijun_panvk_eval_caps_policy(&pol);
    assert(pol.rtuv2_opt_in_enabled == 1);

    setenv("PAN_MESA_DEBUG", "no_rtuv2", 1);
    dijun_panvk_eval_caps_policy(&pol);
    assert(pol.rtuv2_opt_in_enabled == 0);

    setenv("PANVK_ENABLE_RTUV2", "1", 1);
    dijun_panvk_eval_caps_policy(&pol);
    assert(pol.rtuv2_opt_in_enabled == 1);

    /* soft_rt defaults to wide4; explicit no_rt or DIJUN_PANVK_RTUV2_MODE=deny denies RTUv2. */
    clear_test_envs();
    setenv("PANVK_DEBUG", "soft_rt", 1);
    dijun_panvk_eval_caps_policy(&pol);
    assert(pol.rtuv2_soft_rt_requested == 1);
    assert(pol.rtuv2_opt_in_enabled == 1);
    assert(pol.rtuv2_wide_width_hint == 4U);
    assert(pol.rtuv2_mode == DIJUN_PANVK_RTUV2_PASSTHROUGH);

    setenv("DIJUN_PANVK_RTUV2_MODE", "deny", 1);
    dijun_panvk_eval_caps_policy(&pol);
    assert(pol.rtuv2_mode == DIJUN_PANVK_RTUV2_DENY);
    assert(pol.rtuv2_opt_in_enabled == 0);

    unsetenv("DIJUN_PANVK_RTUV2_MODE");
    setenv("PANVK_DEBUG", "no_rt", 1);
    dijun_panvk_eval_caps_policy(&pol);
    assert(pol.rtuv2_mode == DIJUN_PANVK_RTUV2_DENY);

    /* Substring safety: "my_no_dvs_tag" must NOT disable dvs. */
    setenv("PANVK_DEBUG", "my_no_dvs_tag,not_no_rt", 1);
    dijun_panvk_eval_caps_policy(&pol);
    assert(pol.dvs_enabled == 1);
    assert(pol.rtuv2_mode == DIJUN_PANVK_RTUV2_PASSTHROUGH);

    clear_test_envs();
    printf("[OK] test_default_mali_baseline_and_caps_policy\n");
}

static void test_panvk_rtuv2_passthrough_deny_gppa_features_props(void) {
    clear_test_envs();
    g_mock_panvk_has_rtuv2 = 1;
    g_mock_panvk_create_dev_calls = 0;

    dijun_vk_test_bind_panvk_fallback(mock_panvk_gipa, NULL);
    dijun_vk_test_bind_panvk_gppa(mock_panvk_gipa);

    VkInstance inst = (VkInstance)(uintptr_t)0x1000ULL;
    VkPhysicalDevice pd = (VkPhysicalDevice)(uintptr_t)0x2000ULL;

    typedef VkResult (*enum_fn_t)(VkPhysicalDevice, const char *, uint32_t *, vk_ext_prop_t *);
    typedef VkResult (*cdev_fn_t)(VkPhysicalDevice, const vk_device_create_info_t *, const void *, VkDevice *);
    typedef PFN_vkVoidFunction (*gdpa_fn_t)(VkDevice, const char *);
    typedef void (*pd_query_fn_t)(VkPhysicalDevice, void *);

    enum_fn_t fn_enum = (enum_fn_t)(void *)vk_icdGetInstanceProcAddr(inst, "vkEnumerateDeviceExtensionProperties");
    cdev_fn_t fn_cdev = (cdev_fn_t)(void *)vk_icdGetInstanceProcAddr(inst, "vkCreateDevice");
    gdpa_fn_t fn_gdpa = (gdpa_fn_t)(void *)vk_icdGetInstanceProcAddr(inst, "vkGetDeviceProcAddr");
    pd_query_fn_t fn_f2 = (pd_query_fn_t)(void *)vk_icdGetInstanceProcAddr(inst, "vkGetPhysicalDeviceFeatures2");
    pd_query_fn_t fn_f2_khr = (pd_query_fn_t)(void *)vk_icdGetInstanceProcAddr(inst, "vkGetPhysicalDeviceFeatures2KHR");
    pd_query_fn_t fn_p2 = (pd_query_fn_t)(void *)vk_icdGetInstanceProcAddr(inst, "vkGetPhysicalDeviceProperties2");
    pd_query_fn_t fn_p2_khr = (pd_query_fn_t)(void *)vk_icdGetInstanceProcAddr(inst, "vkGetPhysicalDeviceProperties2KHR");
    assert(fn_enum && fn_cdev && fn_gdpa && fn_f2 && fn_f2_khr && fn_p2 && fn_p2_khr);

    /* Also resolve via vk_icdGetPhysicalDeviceProcAddr (P2-2). */
    enum_fn_t gppa_enum = (enum_fn_t)(void *)vk_icdGetPhysicalDeviceProcAddr(inst, "vkEnumerateDeviceExtensionProperties");
    cdev_fn_t gppa_cdev = (cdev_fn_t)(void *)vk_icdGetPhysicalDeviceProcAddr(inst, "vkCreateDevice");
    pd_query_fn_t gppa_f2 = (pd_query_fn_t)(void *)vk_icdGetPhysicalDeviceProcAddr(inst, "vkGetPhysicalDeviceFeatures2");
    pd_query_fn_t gppa_p2 = (pd_query_fn_t)(void *)vk_icdGetPhysicalDeviceProcAddr(inst, "vkGetPhysicalDeviceProperties2");
    assert(gppa_enum == fn_enum);
    assert(gppa_cdev == fn_cdev);
    assert(gppa_f2 == fn_f2);
    assert(gppa_p2 == fn_p2);

    /* 1. Passthrough mode: extensions, Features2, Properties2 & procs pass through. */
    uint32_t cnt = 0U;
    assert(fn_enum(pd, NULL, &cnt, NULL) == VK_SUCCESS);
    assert(cnt == 5U);
    vk_ext_prop_t exts[8];
    assert(fn_enum(pd, NULL, &cnt, exts) == VK_SUCCESS);
    assert(cnt == 5U);

    test_vk_dummy_other_features_t f_other = { TEST_VK_STYPE_PD_DUMMY_OTHER, NULL, 0U };
    test_vk_rq_features_khr_t f_rq = { TEST_VK_STYPE_PD_RAY_QUERY_FEATURES_KHR, &f_other, 0U };
    test_vk_as_features_khr_t f_as = { TEST_VK_STYPE_PD_ACCEL_STRUCT_FEATURES_KHR, &f_rq, 0, 0, 0, 0, 0 };
    test_vk_pd_features2_t f2 = { TEST_VK_STYPE_PD_FEATURES2, &f_as, 0U };
    fn_f2(pd, &f2);
    assert(f2.dummy_core_feature == 1U);
    assert(f_as.accelerationStructure == 1U);
    assert(f_as.descriptorBindingAccelerationStructureUpdateAfterBind == 1U);
    assert(f_rq.rayQuery == 1U);
    assert(f_other.keep_me_true == 1U);

    test_vk_desc_buf_props_ext_t p_db;
    memset(&p_db, 0, sizeof(p_db));
    p_db.sType = TEST_VK_STYPE_PD_DESC_BUF_PROPS_EXT;
    test_vk_as_props_khr_t p_as;
    memset(&p_as, 0, sizeof(p_as));
    p_as.sType = TEST_VK_STYPE_PD_ACCEL_STRUCT_PROPS_KHR;
    p_as.pNext = &p_db;
    test_vk_pd_props2_t p2 = { TEST_VK_STYPE_PD_PROPS2, &p_as, 0U };
    fn_p2(pd, &p2);
    assert(p2.dummy_vendor_id == 0x13B5U);
    assert(p_as.maxPrimitiveCount == (1ULL << 29) - 1ULL);
    assert(p_as.minAccelerationStructureScratchOffsetAlignment == 64U);
    assert(p_db.storageBufferDescriptorSize == 32U);
    assert(p_db.accelerationStructureDescriptorSize == 32U);

    const char *req_rt[] = { "VK_KHR_swapchain", "VK_KHR_acceleration_structure", "VK_KHR_ray_query" };
    vk_device_create_info_t ci;
    memset(&ci, 0, sizeof(ci));
    ci.enabledExtensionCount = 3U;
    ci.ppEnabledExtensionNames = req_rt;
    VkDevice dev = NULL;
    assert(fn_cdev(pd, &ci, NULL, &dev) == VK_SUCCESS);
    assert(dev != NULL);
    assert(g_mock_panvk_create_dev_calls == 1);

    assert(fn_gdpa(dev, "vkCreateAccelerationStructureKHR") == mock_rt_create_as_stub);
    assert(fn_gdpa(dev, "vkCmdBuildAccelerationStructuresKHR") == mock_rt_build_as_stub);
    assert(fn_gdpa(dev, "vkCmdDispatch") == mock_normal_vk_stub);
    assert(vk_icdGetInstanceProcAddr(inst, "vkCreateAccelerationStructureKHR") == mock_rt_create_as_stub);
    assert(vk_icdGetPhysicalDeviceProcAddr(inst, "vkCreateAccelerationStructureKHR") == mock_rt_create_as_stub);

    /* Never forge Class B/C/D HUAWEI HPS entrypoints on GIPA, GDPA, or GPPA! */
    assert(fn_gdpa(dev, "vkCreateHpsHUAWEI") == NULL);
    assert(fn_gdpa(dev, "vkCmdDispatchHpsHUAWEI") == NULL);
    assert(vk_icdGetInstanceProcAddr(inst, "vkCreateHpsHUAWEI") == NULL);
    assert(vk_icdGetPhysicalDeviceProcAddr(inst, "vkCreateHpsHUAWEI") == NULL);

    /* 2. Non-RTU PanVK ICD: router MUST NOT fabricate RTUv2 extensions or procs. */
    g_mock_panvk_has_rtuv2 = 0;
    cnt = 0U;
    assert(fn_enum(pd, NULL, &cnt, NULL) == VK_SUCCESS);
    assert(cnt == 2U);
    assert(fn_gdpa(dev, "vkCreateAccelerationStructureKHR") == NULL);
    assert(vk_icdGetInstanceProcAddr(inst, "vkCreateAccelerationStructureKHR") == NULL);
    assert(vk_icdGetPhysicalDeviceProcAddr(inst, "vkCreateAccelerationStructureKHR") == NULL);

    /* 3. DENY mode (P2-2): strips extensions, Features2/KHR, Properties2/KHR,
     *    GPPA, GIPA, GDPA, and Fail-Closed CreateDevice! */
    g_mock_panvk_has_rtuv2 = 1;
    setenv("DIJUN_PANVK_RTUV2_MODE", "deny", 1);

    cnt = 0U;
    assert(gppa_enum(pd, NULL, &cnt, NULL) == VK_SUCCESS);
    assert(cnt == 2U);

    uint32_t small_cnt = 1U;
    assert(fn_enum(pd, NULL, &small_cnt, exts) == VK_INCOMPLETE);
    assert(small_cnt == 1U);
    assert(!dijun_panvk_is_rtuv2_extension_name(exts[0].extensionName));

    cnt = 8U;
    assert(fn_enum(pd, NULL, &cnt, exts) == VK_SUCCESS);
    assert(cnt == 2U);
    for (uint32_t i = 0U; i < cnt; ++i) {
        assert(!dijun_panvk_is_rtuv2_extension_name(exts[i].extensionName));
    }

    /* Features2 & Features2KHR MUST zero RTUv2 structs while keeping non-RT intact. */
    f_other.keep_me_true = 0U;
    f_rq.rayQuery = 1U;
    f_as.accelerationStructure = 1U;
    f_as.descriptorBindingAccelerationStructureUpdateAfterBind = 1U;
    gppa_f2(pd, &f2);
    assert(f2.dummy_core_feature == 1U);
    assert(f_other.keep_me_true == 1U);
    assert(f_as.accelerationStructure == 0U);
    assert(f_as.accelerationStructureCaptureReplay == 0U);
    assert(f_as.accelerationStructureIndirectBuild == 0U);
    assert(f_as.accelerationStructureHostCommands == 0U);
    assert(f_as.descriptorBindingAccelerationStructureUpdateAfterBind == 0U);
    assert(f_rq.rayQuery == 0U);

    f_other.keep_me_true = 0U;
    f_rq.rayQuery = 1U;
    f_as.accelerationStructure = 1U;
    fn_f2_khr(pd, &f2);
    assert(f_other.keep_me_true == 1U);
    assert(f_as.accelerationStructure == 0U);
    assert(f_rq.rayQuery == 0U);

    /* Properties2 & Properties2KHR MUST zero RTUv2 props while keeping non-RT intact. */
    p_db.storageBufferDescriptorSize = 0U;
    p_db.accelerationStructureDescriptorSize = 32U;
    p_as.maxPrimitiveCount = 12345ULL;
    gppa_p2(pd, &p2);
    assert(p2.dummy_vendor_id == 0x13B5U);
    assert(p_as.maxGeometryCount == 0ULL);
    assert(p_as.maxInstanceCount == 0ULL);
    assert(p_as.maxPrimitiveCount == 0ULL);
    assert(p_as.maxPerStageDescriptorAccelerationStructures == 0U);
    assert(p_as.maxDescriptorSetAccelerationStructures == 0U);
    assert(p_as.minAccelerationStructureScratchOffsetAlignment == 0U);
    assert(p_db.storageBufferDescriptorSize == 32U);
    assert(p_db.accelerationStructureDescriptorSize == 0U);
    assert(p_db.accelerationStructureCaptureReplayDescriptorDataSize == 0U);

    p_as.maxPrimitiveCount = 999ULL;
    p_db.accelerationStructureDescriptorSize = 32U;
    fn_p2_khr(pd, &p2);
    assert(p_as.maxPrimitiveCount == 0ULL);
    assert(p_db.accelerationStructureDescriptorSize == 0U);
    assert(p_db.storageBufferDescriptorSize == 32U);

    /* GPPA + GIPA + GDPA all return NULL for RTUv2 procs under DENY. */
    assert(vk_icdGetPhysicalDeviceProcAddr(inst, "vkCreateAccelerationStructureKHR") == NULL);
    assert(vk_icdGetPhysicalDeviceProcAddr(inst, "vkCmdBuildAccelerationStructuresKHR") == NULL);
    assert(vk_icdGetPhysicalDeviceProcAddr(inst, "vkCreateDeferredOperationKHR") == NULL);
    assert(vk_icdGetPhysicalDeviceProcAddr(inst, "vkCmdDispatch") == mock_normal_vk_stub);
    assert(vk_icdGetInstanceProcAddr(inst, "vkCreateAccelerationStructureKHR") == NULL);
    assert(fn_gdpa(dev, "vkCreateAccelerationStructureKHR") == NULL);
    assert(fn_gdpa(dev, "vkCmdBuildAccelerationStructuresKHR") == NULL);
    assert(fn_gdpa(dev, "vkCreateDeferredOperationKHR") == NULL);
    assert(fn_gdpa(dev, "vkCmdDispatch") == mock_normal_vk_stub);

    int calls_before = g_mock_panvk_create_dev_calls;
    VkDevice denied_dev = NULL;
    assert(gppa_cdev(pd, &ci, NULL, &denied_dev) == VK_ERROR_EXTENSION_NOT_PRESENT);
    assert(denied_dev == NULL);
    assert(g_mock_panvk_create_dev_calls == calls_before);

    /* Non-RT CreateDevice still succeeds under RTUv2 deny. */
    const char *req_base[] = { "VK_KHR_swapchain" };
    ci.enabledExtensionCount = 1U;
    ci.ppEnabledExtensionNames = req_base;
    assert(fn_cdev(pd, &ci, NULL, &denied_dev) == VK_SUCCESS);
    assert(g_mock_panvk_create_dev_calls == calls_before + 1);

    dijun_vk_test_bind_panvk_fallback(NULL, NULL);

    /* 4. Closed-source Mali-Hybris path stays completely isolated from PanVK RTUv2 deny. */
    g_mock_mali_create_dev_calls = 0;
    dijun_vk_test_bind_mock_backend(mock_mali_create_dev, mock_mali_gdpa);
    cdev_fn_t mali_cdev = (cdev_fn_t)(void *)vk_icdGetInstanceProcAddr(inst, "vkCreateDevice");
    assert(mali_cdev != NULL);
    ci.enabledExtensionCount = 3U;
    ci.ppEnabledExtensionNames = req_rt;
    VkDevice mdev = NULL;
    assert(mali_cdev(pd, &ci, NULL, &mdev) == VK_SUCCESS);
    assert(mdev != NULL);
    assert(g_mock_mali_create_dev_calls == 1);
    dijun_vk_test_bind_mock_backend(NULL, NULL);

    clear_test_envs();
    printf("[OK] test_panvk_rtuv2_passthrough_deny_gppa_features_props\n");
}

static void *concurrent_worker(void *arg) {
    int tid = (int)(intptr_t)arg;
    VkInstance inst = (VkInstance)(uintptr_t)0x1000ULL;
    VkPhysicalDevice pd = (VkPhysicalDevice)(uintptr_t)0x2000ULL;
    VkDevice dev = (VkDevice)(uintptr_t)0x55AA0001ULL;

    typedef VkResult (*enum_fn_t)(VkPhysicalDevice, const char *, uint32_t *, vk_ext_prop_t *);
    typedef PFN_vkVoidFunction (*gdpa_fn_t)(VkDevice, const char *);
    typedef void (*pd_query_fn_t)(VkPhysicalDevice, void *);

    for (int i = 0; i < 400; ++i) {
        dijun_panvk_caps_policy_t pol;
        dijun_panvk_eval_caps_policy(&pol);
        assert(pol.zero_regular_grow_on_gpf == 1);

        enum_fn_t fn_enum = (enum_fn_t)(void *)vk_icdGetPhysicalDeviceProcAddr(inst, "vkEnumerateDeviceExtensionProperties");
        gdpa_fn_t fn_gdpa = (gdpa_fn_t)(void *)vk_icdGetInstanceProcAddr(inst, "vkGetDeviceProcAddr");
        pd_query_fn_t fn_f2 = (pd_query_fn_t)(void *)vk_icdGetPhysicalDeviceProcAddr(inst, "vkGetPhysicalDeviceFeatures2");
        pd_query_fn_t fn_p2 = (pd_query_fn_t)(void *)vk_icdGetPhysicalDeviceProcAddr(inst, "vkGetPhysicalDeviceProperties2");
        assert(fn_enum && fn_gdpa && fn_f2 && fn_p2);

        uint32_t cnt = 0U;
        assert(fn_enum(pd, NULL, &cnt, NULL) == VK_SUCCESS);
        assert(cnt == 2U);

        test_vk_rq_features_khr_t rq = { TEST_VK_STYPE_PD_RAY_QUERY_FEATURES_KHR, NULL, 1U };
        test_vk_as_features_khr_t as = { TEST_VK_STYPE_PD_ACCEL_STRUCT_FEATURES_KHR, &rq, 1, 0, 0, 0, 1 };
        test_vk_pd_features2_t f2 = { TEST_VK_STYPE_PD_FEATURES2, &as, 0U };
        fn_f2(pd, &f2);
        assert(as.accelerationStructure == 0U);
        assert(rq.rayQuery == 0U);

        test_vk_as_props_khr_t ap;
        memset(&ap, 0, sizeof(ap));
        ap.sType = TEST_VK_STYPE_PD_ACCEL_STRUCT_PROPS_KHR;
        test_vk_pd_props2_t p2 = { TEST_VK_STYPE_PD_PROPS2, &ap, 0U };
        fn_p2(pd, &p2);
        assert(ap.maxPrimitiveCount == 0ULL);

        assert(fn_gdpa(dev, "vkCreateAccelerationStructureKHR") == NULL);
        assert(vk_icdGetPhysicalDeviceProcAddr(inst, "vkCreateAccelerationStructureKHR") == NULL);
        if ((i + tid) % 13 == 0) {
            assert(fn_gdpa(dev, "vkCreateHpsHUAWEI") == NULL);
            assert(vk_icdGetPhysicalDeviceProcAddr(inst, "vkCreateHpsHUAWEI") == NULL);
        }
    }
    return NULL;
}

static void test_concurrent_rtuv2_deny_tsan(void) {
    clear_test_envs();
    g_mock_panvk_has_rtuv2 = 1;
    setenv("DIJUN_PANVK_RTUV2_MODE", "deny", 1);
    dijun_vk_test_bind_panvk_fallback(mock_panvk_gipa, NULL);
    dijun_vk_test_bind_panvk_gppa(mock_panvk_gipa);

    pthread_t th[8];
    for (int i = 0; i < 8; ++i) {
        assert(pthread_create(&th[i], NULL, concurrent_worker, (void *)(intptr_t)i) == 0);
    }
    for (int i = 0; i < 8; ++i) {
        assert(pthread_join(th[i], NULL) == 0);
    }

    dijun_vk_test_bind_panvk_fallback(NULL, NULL);
    clear_test_envs();
    printf("[OK] test_concurrent_rtuv2_deny_tsan\n");
}
#endif

static void *fb_cdev_fail_worker(void *arg) {
    (void)arg;
    typedef VkResult (*cdev_fn_t)(VkPhysicalDevice, const vk_device_create_info_t *, const void *, VkDevice *);
    VkInstance inst = (VkInstance)(uintptr_t)0x1000ULL;
    VkPhysicalDevice pd = (VkPhysicalDevice)(uintptr_t)0x2000ULL;
    cdev_fn_t fn_cdev = (cdev_fn_t)(void *)vk_icdGetInstanceProcAddr(inst, "vkCreateDevice");
    assert(fn_cdev != NULL);
    const char *exts[] = { "VK_KHR_swapchain" };
    vk_device_create_info_t ci;
    memset(&ci, 0, sizeof(ci));
    ci.enabledExtensionCount = 1U;
    ci.ppEnabledExtensionNames = exts;
    for (int i = 0; i < 64; ++i) {
        VkDevice dev = (VkDevice)(uintptr_t)0x1ULL;
        errno = EPERM;
        assert(fn_cdev(pd, &ci, NULL, &dev) == -3);
        assert(errno == EPERM);
        assert(dev == NULL);
    }
    return NULL;
}

static void test_fb_create_device_failure_hilog(void) {
    clear_test_envs();
    dijun_trace_clear();
#ifndef DIJUN_G2_NO_HILOG_MOCK
    pthread_mutex_lock(&g_hilog_mu);
    g_hilog_calls = 0;
    g_hilog_last_msg[0] = '\0';
    pthread_mutex_unlock(&g_hilog_mu);
#endif

    dijun_vk_test_bind_panvk_fallback(mock_panvk_gipa, NULL);
    dijun_vk_test_bind_panvk_gppa(mock_panvk_gipa);

    typedef VkResult (*cdev_fn_t)(VkPhysicalDevice, const vk_device_create_info_t *, const void *, VkDevice *);
    VkInstance inst = (VkInstance)(uintptr_t)0x1000ULL;
    VkPhysicalDevice pd = (VkPhysicalDevice)(uintptr_t)0x2000ULL;
    cdev_fn_t fn_cdev = (cdev_fn_t)(void *)vk_icdGetInstanceProcAddr(inst, "vkCreateDevice");
    assert(fn_cdev != NULL);

    /* Case 1: rc=-3 with 2 extensions + strict errno=EPERM preservation */
    const char *exts2[] = { "VK_KHR_swapchain", "VK_OHOS_surface" };
    vk_device_create_info_t ci;
    memset(&ci, 0, sizeof(ci));
    ci.enabledExtensionCount = 2U;
    ci.ppEnabledExtensionNames = exts2;
    VkDevice dev = (VkDevice)(uintptr_t)0x1234ULL;
    __atomic_store_n(&g_mock_panvk_create_dev_rc, (VkResult)-3, __ATOMIC_RELAXED);
    errno = EPERM;
    assert(fn_cdev(pd, &ci, NULL, &dev) == -3);
    assert(errno == EPERM);
    assert(dev == NULL);
#ifndef DIJUN_G2_NO_HILOG_MOCK
    pthread_mutex_lock(&g_hilog_mu);
    assert(g_hilog_calls == 1 && g_hilog_last_type == 3 && g_hilog_last_level == 6 &&
           g_hilog_last_domain == 0xD002516u);
    assert(strcmp(g_hilog_last_tag, "DIJUN_GPU_VK") == 0);
    assert(strstr(g_hilog_last_msg, "rc=-3") != NULL);
    assert(strstr(g_hilog_last_msg, "ext_cnt=2") != NULL);
    assert(strstr(g_hilog_last_msg, "VK_KHR_swapchain,VK_OHOS_surface") != NULL);
    pthread_mutex_unlock(&g_hilog_mu);
#endif

    dijun_trace_event_t evs[4];
    size_t nev = dijun_trace_snapshot(evs, 4U);
    assert(nev >= 1U && strcmp(evs[nev - 1U].cat, "VK_FB_CDEV") == 0 && evs[nev - 1U].code == -3);

    /* Case 2: rc=-7 with 10 extensions (truncates after 8 with +(2)) + errno preservation */
    const char *exts10[] = {
        "VK_EXT_0", "VK_EXT_1", "VK_EXT_2", "VK_EXT_3", "VK_EXT_4",
        "VK_EXT_5", "VK_EXT_6", "VK_EXT_7", "VK_EXT_8", "VK_EXT_9"
    };
    ci.enabledExtensionCount = 10U;
    ci.ppEnabledExtensionNames = exts10;
    __atomic_store_n(&g_mock_panvk_create_dev_rc, (VkResult)-7, __ATOMIC_RELAXED);
    errno = EPERM;
    assert(fn_cdev(pd, &ci, NULL, &dev) == -7);
    assert(errno == EPERM);
#ifndef DIJUN_G2_NO_HILOG_MOCK
    pthread_mutex_lock(&g_hilog_mu);
    assert(g_hilog_calls == 2 && strstr(g_hilog_last_msg, "rc=-7") != NULL);
    assert(strstr(g_hilog_last_msg, "ext_cnt=10") != NULL);
    assert(strstr(g_hilog_last_msg, "+(2)") != NULL);
    pthread_mutex_unlock(&g_hilog_mu);
#else
    nev = dijun_trace_snapshot(evs, 4U);
    assert(nev >= 1U && strcmp(evs[nev - 1U].cat, "VK_FB_CDEV") == 0 && evs[nev - 1U].code == -7);
#endif

    /* Case 3: NULL / 0 / null_ptrs / NULL element boundaries */
    __atomic_store_n(&g_mock_panvk_create_dev_rc, (VkResult)-3, __ATOMIC_RELAXED);
    errno = EPERM;
    assert(fn_cdev(pd, NULL, NULL, &dev) == -3 && errno == EPERM);
#ifndef DIJUN_G2_NO_HILOG_MOCK
    pthread_mutex_lock(&g_hilog_mu);
    assert(strstr(g_hilog_last_msg, "(ci=null)") != NULL);
    pthread_mutex_unlock(&g_hilog_mu);
#endif

    ci.enabledExtensionCount = 0U;
    ci.ppEnabledExtensionNames = NULL;
    assert(fn_cdev(pd, &ci, NULL, &dev) == -3);
#ifndef DIJUN_G2_NO_HILOG_MOCK
    pthread_mutex_lock(&g_hilog_mu);
    assert(strstr(g_hilog_last_msg, "(none)") != NULL);
    pthread_mutex_unlock(&g_hilog_mu);
#endif

    ci.enabledExtensionCount = 2U;
    ci.ppEnabledExtensionNames = NULL;
    assert(fn_cdev(pd, &ci, NULL, &dev) == -3);
#ifndef DIJUN_G2_NO_HILOG_MOCK
    pthread_mutex_lock(&g_hilog_mu);
    assert(strstr(g_hilog_last_msg, "(null_ptrs)") != NULL);
    pthread_mutex_unlock(&g_hilog_mu);
#endif

    const char *exts_null_elem[] = { NULL, "VK_KHR_swapchain" };
    ci.enabledExtensionCount = 2U;
    ci.ppEnabledExtensionNames = exts_null_elem;
    assert(fn_cdev(pd, &ci, NULL, &dev) == -3);
#ifndef DIJUN_G2_NO_HILOG_MOCK
    pthread_mutex_lock(&g_hilog_mu);
    assert(strstr(g_hilog_last_msg, "<null>,VK_KHR_swapchain") != NULL);
    pthread_mutex_unlock(&g_hilog_mu);
#endif

    /* Case 4: 8-thread concurrent failure logging under TSan + errno preservation */
    pthread_t th[8];
    for (int i = 0; i < 8; ++i) {
        assert(pthread_create(&th[i], NULL, fb_cdev_fail_worker, NULL) == 0);
    }
    for (int i = 0; i < 8; ++i) {
        assert(pthread_join(th[i], NULL) == 0);
    }

    __atomic_store_n(&g_mock_panvk_create_dev_rc, VK_SUCCESS, __ATOMIC_RELAXED);
    dijun_vk_test_bind_panvk_fallback(NULL, NULL);
#ifdef DIJUN_G2_NO_HILOG_MOCK
    printf("[OK] test_fb_create_device_failure_no_hilog_8t\n");
#else
    printf("[OK] test_fb_create_device_failure_hilog_8t\n");
#endif
}

int main(void) {
#ifdef DIJUN_G2_NO_HILOG_MOCK
    test_fb_create_device_failure_hilog();
    printf("TEST_G2_NO_HILOG_NEGATIVE=PASS\n");
#else
    test_default_mali_baseline_and_caps_policy();
    test_panvk_rtuv2_passthrough_deny_gppa_features_props();
    test_fb_create_device_failure_hilog();
    test_concurrent_rtuv2_deny_tsan();
    printf("TEST_G2_GPU_OVERTAKE_RTUV2_GUARD=PASS\n");
#endif
    return 0;
}
