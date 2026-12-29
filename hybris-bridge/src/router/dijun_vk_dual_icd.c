/* SPDX-License-Identifier: Apache-2.0 */
#define _GNU_SOURCE
#include "dijun_bionic_abi.h"
#include "dijun_bionic_loader.h"
#include "dijun_gpu_router.h"
#include "dijun_hybris_lazy.h"
#include "dijun_mali_trace.h"
#include "dijun_ohos_wsi_bridge.h"
#include "dijun_tcb.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>
#include <linux/sync_file.h>

_Static_assert(sizeof(struct sync_file_info) == 56U, "struct sync_file_info must be 56B");

typedef int32_t VkResult;
typedef uint32_t VkFlags;
typedef void *VkInstance;
typedef void *VkPhysicalDevice;
typedef void *VkDevice;
typedef void *VkQueue;
typedef uint64_t VkImage;
typedef uint64_t VkDeviceMemory;
typedef uint64_t VkSemaphore;
typedef void *(*PFN_vkVoidFunction)(void);

#define VK_SUCCESS                      0
#define VK_INCOMPLETE                   5
#define VK_ERROR_OUT_OF_HOST_MEMORY    (-1)
#define VK_ERROR_INITIALIZATION_FAILED (-3)
#define VK_ERROR_DEVICE_LOST           (-4)
#define VK_ERROR_EXTENSION_NOT_PRESENT   (-7)
#define VK_ERROR_INVALID_EXTERNAL_HANDLE (-1000072003)

#define VK_SEMAPHORE_IMPORT_TEMPORARY_BIT                  0x00000001U
#define VK_FENCE_IMPORT_TEMPORARY_BIT                      0x00000001U
#define VK_STYPE_IMPORT_FENCE_FD_INFO_KHR                  1000115000
#define VK_EXT_FENCE_HANDLE_SYNC_FD                        0x00000008U

/* OHOS Vulkan SDK extension enum values (vulkan_core.h) */
#define VK_STYPE_SURFACE_CREATE_INFO_OHOS                  1000685000
#define VK_STYPE_NATIVE_BUFFER_OHOS                        1000453001
#define VK_STYPE_SWAPCHAIN_IMAGE_CREATE_INFO_OHOS          1000453002
#define VK_STYPE_PHYS_DEV_PRESENTATION_PROPS_OHOS          1000453003
#define VK_STYPE_NATIVE_BUFFER_USAGE_OHOS                  1000452000
#define VK_STYPE_NATIVE_BUFFER_PROPERTIES_OHOS             1000452001
#define VK_STYPE_NATIVE_BUFFER_FORMAT_PROPS_OHOS           1000452002
#define VK_STYPE_IMPORT_NATIVE_BUFFER_INFO_OHOS            1000452003
#define VK_STYPE_MEMORY_GET_NATIVE_BUFFER_INFO_OHOS        1000452004
#define VK_STYPE_EXTERNAL_FORMAT_OHOS                      1000452005
#define VK_STYPE_EXTERNAL_MEMORY_IMAGE_CREATE_INFO         1000072001
#define VK_STYPE_EXTERNAL_MEMORY_ALLOCATE_INFO             1000072002
#define VK_STYPE_IMPORT_MEMORY_FD_INFO_KHR                 1000074000
#define VK_STYPE_EXPORT_SEMAPHORE_CREATE_INFO              1000077000
#define VK_STYPE_IMPORT_SEMAPHORE_FD_INFO_KHR              1000079000
#define VK_STYPE_SEMAPHORE_GET_FD_INFO_KHR                 1000079001
#define VK_STYPE_MEMORY_DEDICATED_ALLOCATE_INFO            1000127001
#define VK_STYPE_IMAGE_FORMAT_LIST_CREATE_INFO             1000147000
#define VK_STYPE_SAMPLER_YCBCR_CONVERSION_INFO             1000156001
#define VK_STYPE_IMAGE_DRM_MODIFIER_LIST_CREATE_INFO_EXT   1000158003
#define VK_STYPE_IMAGE_DRM_MODIFIER_EXPLICIT_CREATE_INFO   1000158004
#define VK_STYPE_IMAGE_STENCIL_USAGE_CREATE_INFO           1000246000
#define VK_STYPE_PHYS_DEV_EXT_IMAGE_FORMAT_INFO            1000071003
#define VK_STYPE_EXT_IMAGE_FORMAT_PROPS                    1000071004
#define VK_STYPE_DEBUG_REPORT_CALLBACK_CREATE_INFO_EXT     1000011000
#define VK_STYPE_DEBUG_UTILS_MESSENGER_CREATE_INFO_EXT     1000128004
#define VK_STYPE_DEVICE_DEVICE_MEMORY_REPORT_CREATE_INFO_EXT 1000284001

#define VK_EXT_MEM_HANDLE_OHOS_NB                          0x00002000U
#define VK_EXT_MEM_HANDLE_OH_NB                            0x00008000U
#define VK_EXT_MEM_HANDLE_SYNC_FD                          0x00000010U

/* Android Vulkan values (NDK r30 + AOSP hwvulkan/VK_ANDROID_native_buffer) */
#define VK_STYPE_NATIVE_BUFFER_ANDROID                     1000010000
#define VK_STYPE_SWAPCHAIN_IMAGE_CREATE_INFO_ANDROID       1000010001
#define VK_STYPE_PHYS_DEV_PRESENTATION_PROPS_ANDROID       1000010002
#define VK_STYPE_AHB_USAGE_ANDROID                         1000129000
#define VK_STYPE_AHB_PROPERTIES_ANDROID                    1000129001
#define VK_STYPE_AHB_FORMAT_PROPS_ANDROID                  1000129002
#define VK_STYPE_IMPORT_AHB_INFO_ANDROID                   1000129003
#define VK_STYPE_MEMORY_GET_AHB_INFO_ANDROID               1000129004
#define VK_STYPE_EXTERNAL_FORMAT_ANDROID                   1000129005
#define VK_EXT_MEM_HANDLE_ANDROID_AHB                      0x00000400U

typedef struct vk_struct_hdr {
    int32_t sType;
    uint32_t pad;
    void *pNext;
} vk_struct_hdr_t;

typedef struct vk_const_hdr {
    int32_t sType;
    uint32_t pad;
    const void *pNext;
} vk_const_hdr_t;

typedef struct vk_ext_prop {
    char extensionName[256];
    uint32_t specVersion;
} vk_ext_prop_t;

typedef struct vk_inst_create_info {
    int32_t sType;
    uint32_t pad0;
    const void *pNext;
    VkFlags flags;
    const void *pApplicationInfo;
    uint32_t enabledLayerCount;
    const char *const *ppEnabledLayerNames;
    uint32_t enabledExtensionCount;
    const char *const *ppEnabledExtensionNames;
} vk_inst_create_info_t;

typedef struct vk_device_create_info {
    int32_t sType;
    uint32_t pad0;
    const void *pNext;
    VkFlags flags;
    uint32_t queueCreateInfoCount;
    const void *pQueueCreateInfos;
    uint32_t enabledLayerCount;
    const char *const *ppEnabledLayerNames;
    uint32_t enabledExtensionCount;
    const char *const *ppEnabledExtensionNames;
    const void *pEnabledFeatures;
} vk_device_create_info_t;

/* Exact 88-byte 64-bit VkImageCreateInfo layout */
typedef struct vk_image_create_info {
    int32_t sType;
    uint32_t pad0;
    const void *pNext;
    VkFlags flags;
    int32_t imageType;
    int32_t format;
    uint32_t extent_w;
    uint32_t extent_h;
    uint32_t extent_d;
    uint32_t mipLevels;
    uint32_t arrayLayers;
    int32_t samples;
    int32_t tiling;
    VkFlags usage;
    int32_t sharingMode;
    uint32_t queueFamilyIndexCount;
    const uint32_t *pQueueFamilyIndices;
    int32_t initialLayout;
    uint32_t pad1;
} vk_image_create_info_t;
_Static_assert(sizeof(vk_image_create_info_t) == 88U, "VkImageCreateInfo must be 88B");

/* Exact 32-byte 64-bit VkMemoryAllocateInfo layout */
typedef struct vk_mem_alloc_info {
    int32_t sType;
    uint32_t pad0;
    const void *pNext;
    uint64_t allocationSize;
    uint32_t memoryTypeIndex;
    uint32_t pad1;
} vk_mem_alloc_info_t;
_Static_assert(sizeof(vk_mem_alloc_info_t) == 32U, "VkMemoryAllocateInfo must be 32B");

/* Exact 32-byte 64-bit VkNativeBufferPropertiesOHOS / VkAndroidHardwareBufferPropertiesANDROID */
typedef struct vk_nb_props {
    int32_t sType;
    uint32_t pad0;
    void *pNext;
    uint64_t allocationSize;
    uint32_t memoryTypeBits;
    uint32_t pad1;
} vk_nb_props_t;
_Static_assert(sizeof(vk_nb_props_t) == 32U, "VkNativeBufferPropertiesOHOS must be 32B");

typedef struct vk_submit_info {
    int32_t sType;
    uint32_t pad0;
    const void *pNext;
    uint32_t waitSemaphoreCount;
    const VkSemaphore *pWaitSemaphores;
    const VkFlags *pWaitDstStageMask;
    uint32_t commandBufferCount;
    const void *pCommandBuffers;
    uint32_t signalSemaphoreCount;
    const VkSemaphore *pSignalSemaphores;
} vk_submit_info_t;

/* Exact 48-byte 64-bit VkSemaphoreSubmitInfo & 64-byte VkSubmitInfo2 (Vulkan 1.3 / KHR_synchronization2) */
typedef struct vk_sem_submit_info {
    int32_t sType;
    uint32_t pad0;
    const void *pNext;
    VkSemaphore semaphore;
    uint64_t value;
    uint64_t stageMask;
    uint32_t deviceIndex;
    uint32_t pad1;
} vk_sem_submit_info_t;
_Static_assert(sizeof(vk_sem_submit_info_t) == 48U, "VkSemaphoreSubmitInfo must be 48B");

typedef struct vk_submit_info2 {
    int32_t sType;
    uint32_t pad0;
    const void *pNext;
    VkFlags flags;
    uint32_t waitSemaphoreInfoCount;
    const vk_sem_submit_info_t *pWaitSemaphoreInfos;
    uint32_t commandBufferInfoCount;
    uint32_t pad1;
    const void *pCommandBufferInfos;
    uint32_t signalSemaphoreInfoCount;
    uint32_t pad2;
    const vk_sem_submit_info_t *pSignalSemaphoreInfos;
} vk_submit_info2_t;
_Static_assert(sizeof(vk_submit_info2_t) == 64U, "VkSubmitInfo2 must be 64B");

/* Exact 24-byte OHOS VkNativeBufferOHOS input & 48-byte Android VkNativeBufferANDROID */
typedef struct vk_native_buffer_ohos_in {
    int32_t sType;
    uint32_t pad0;
    const void *pNext;
    void *handle;
} vk_native_buffer_ohos_in_t;
_Static_assert(sizeof(vk_native_buffer_ohos_in_t) == 24U, "VkNativeBufferOHOS must be 24B");

/* Exact 72-byte 64-bit VkNativeBufferANDROID (Android 15/OS4 Mali: usage3 @ +0x38, AHB* @ +0x40) */
typedef struct vk_native_buffer_android {
    int32_t     sType;        /* +0x00 */
    uint32_t    pad0;         /* +0x04 */
    const void *pNext;        /* +0x08 */
    const void *handle;       /* +0x10 */
    int32_t     stride;       /* +0x18 */
    int32_t     format;       /* +0x1c */
    int32_t     usage;        /* +0x20 */
    uint32_t    pad1;         /* +0x24 */
    uint64_t    consumer;     /* +0x28 */
    uint64_t    producer;     /* +0x30 */
    uint64_t    usage3;       /* +0x38 */
    const void *ahb;          /* +0x40 */
} vk_native_buffer_android_t;
_Static_assert(sizeof(vk_native_buffer_android_t) == 72U, "VkNativeBufferANDROID must be 72B");
_Static_assert(offsetof(vk_native_buffer_android_t, usage) == 0x20U, "VkNativeBufferANDROID usage must be at +0x20");
_Static_assert(offsetof(vk_native_buffer_android_t, usage3) == 0x38U, "VkNativeBufferANDROID usage3 must be at +0x38");
_Static_assert(offsetof(vk_native_buffer_android_t, ahb) == 0x40U, "VkNativeBufferANDROID ahb must be at +0x40");

typedef struct vk_img_drm_mod_list {
    int32_t sType;
    uint32_t pad0;
    const void *pNext;
    uint32_t drmFormatModifierCount;
    uint32_t pad1;
    const uint64_t *pDrmFormatModifiers;
} vk_img_drm_mod_list_t;
_Static_assert(sizeof(vk_img_drm_mod_list_t) == 32U, "VkImageDrmFormatModifierListCreateInfoEXT must be 32B");

typedef struct vk_import_nb_node {
    int32_t sType;
    uint32_t pad0;
    const void *pNext;
    void *buffer;
} vk_import_nb_node_t;

typedef struct vk_mem_get_nb_node {
    int32_t sType;
    uint32_t pad0;
    const void *pNext;
    VkDeviceMemory memory;
} vk_mem_get_nb_node_t;

typedef struct vk_ext_mem_create_node {
    int32_t sType;
    uint32_t pad0;
    const void *pNext;
    VkFlags handleTypes;
} vk_ext_mem_create_node_t;

typedef struct vk_sem_get_fd_info {
    int32_t sType;
    uint32_t pad0;
    const void *pNext;
    VkSemaphore semaphore;
    int32_t handleType;
} vk_sem_get_fd_info_t;

typedef struct vk_import_sem_fd_info {
    int32_t     sType;        /* +0x00 */
    uint32_t    pad0;         /* +0x04 */
    const void *pNext;        /* +0x08 */
    VkSemaphore semaphore;    /* +0x10 */
    VkFlags     flags;        /* +0x18 */
    int32_t     handleType;   /* +0x1c */
    int         fd;           /* +0x20 */
    uint32_t    pad1;         /* +0x24 */
} vk_import_sem_fd_info_t;
_Static_assert(sizeof(vk_import_sem_fd_info_t) == 40U, "VkImportSemaphoreFdInfoKHR must be 40B");

typedef struct vk_import_fence_fd_info {
    int32_t     sType;        /* +0x00 (1000115000) */
    uint32_t    pad0;         /* +0x04 */
    const void *pNext;        /* +0x08 */
    uint64_t    fence;        /* +0x10 */
    VkFlags     flags;        /* +0x18 */
    int32_t     handleType;   /* +0x1c */
    int         fd;           /* +0x20 */
    uint32_t    pad1;         /* +0x24 */
} vk_import_fence_fd_info_t;
_Static_assert(sizeof(vk_import_fence_fd_info_t) == 40U, "VkImportFenceFdInfoKHR must be 40B");

typedef struct vk_ohos_surf_ci {
    int32_t     sType;        /* +0x00 (1000685000) */
    uint32_t    pad0;         /* +0x04 */
    const void *pNext;        /* +0x08 */
    VkFlags     flags;        /* +0x10 */
    uint32_t    pad1;         /* +0x14 */
    void       *window;       /* +0x18 */
} vk_ohos_surf_ci_t;
_Static_assert(sizeof(vk_ohos_surf_ci_t) == 32U, "VkSurfaceCreateInfoOHOS must be 32B");
_Static_assert(offsetof(vk_ohos_surf_ci_t, window) == 24U, "VkSurfaceCreateInfoOHOS window @ +0x18");

/* Exact 72-byte 64-bit VkNativeBufferFormatPropertiesOHOS / VkAndroidHardwareBufferFormatPropertiesANDROID */
typedef struct vk_nb_format_props {
    int32_t  sType;                              /* +0x00 */
    uint32_t pad0;                               /* +0x04 */
    void    *pNext;                              /* +0x08 */
    int32_t  format;                             /* +0x10 */
    uint32_t pad1;                               /* +0x14 */
    uint64_t externalFormat;                     /* +0x18 */
    uint32_t formatFeatures;                     /* +0x20 */
    uint32_t components[4];                      /* +0x24..+0x33 */
    int32_t  suggestedYcbcrModel;                /* +0x34 */
    int32_t  suggestedYcbcrRange;                /* +0x38 */
    int32_t  suggestedXChromaOffset;             /* +0x3c */
    int32_t  suggestedYChromaOffset;             /* +0x40 */
    uint32_t pad2;                               /* +0x44 */
} vk_nb_format_props_t;
_Static_assert(sizeof(vk_nb_format_props_t) == 72U, "VkNativeBufferFormatPropertiesOHOS must be 72B");

/* Exact 64-byte 64-bit VkSamplerYcbcrConversionCreateInfo */
typedef struct vk_sampler_ycbcr_ci {
    int32_t     sType;                           /* +0x00 */
    uint32_t    pad0;                            /* +0x04 */
    const void *pNext;                           /* +0x08 */
    int32_t     format;                          /* +0x10 */
    int32_t     ycbcrModel;                      /* +0x14 */
    int32_t     ycbcrRange;                      /* +0x18 */
    uint32_t    components[4];                   /* +0x1c..+0x2b */
    int32_t     xChromaOffset;                   /* +0x2c */
    int32_t     yChromaOffset;                   /* +0x30 */
    int32_t     chromaFilter;                    /* +0x34 */
    uint32_t    forceExplicitReconstruction;     /* +0x38 */
    uint32_t    pad1;                            /* +0x3c */
} vk_sampler_ycbcr_ci_t;
_Static_assert(sizeof(vk_sampler_ycbcr_ci_t) == 64U, "VkSamplerYcbcrConversionCreateInfo must be 64B");

/* Exact 40-byte 64-bit VkPhysicalDeviceImageFormatInfo2 */
typedef struct vk_phys_dev_img_fmt_info2 {
    int32_t     sType;                           /* +0x00 */
    uint32_t    pad0;                            /* +0x04 */
    const void *pNext;                           /* +0x08 */
    int32_t     format;                          /* +0x10 */
    int32_t     type;                            /* +0x14 */
    int32_t     tiling;                          /* +0x18 */
    VkFlags     usage;                           /* +0x1c */
    VkFlags     flags;                           /* +0x20 */
    uint32_t    pad1;                            /* +0x24 */
} vk_phys_dev_img_fmt_info2_t;
_Static_assert(sizeof(vk_phys_dev_img_fmt_info2_t) == 40U, "VkPhysicalDeviceImageFormatInfo2 must be 40B");

/* Exact 32-byte 64-bit VkExternalImageFormatProperties */
typedef struct vk_ext_img_fmt_props {
    int32_t  sType;                              /* +0x00 */
    uint32_t pad0;                               /* +0x04 */
    void    *pNext;                              /* +0x08 */
    VkFlags  externalMemoryFeatures;             /* +0x10 */
    VkFlags  exportFromImportedHandleTypes;      /* +0x14 */
    VkFlags  compatibleHandleTypes;              /* +0x18 */
    uint32_t pad1;                               /* +0x1c */
} vk_ext_img_fmt_props_t;
_Static_assert(sizeof(vk_ext_img_fmt_props_t) == 32U, "VkExternalImageFormatProperties must be 32B");

/* Vulkan host-callback structures (Vulkan 1.3/1.4 AArch64 ABI) */
typedef struct vk_alloc_callbacks {
    void *pUserData;               /* +0x00 */
    void *pfnAllocation;           /* +0x08 */
    void *pfnReallocation;         /* +0x10 */
    void *pfnFree;                 /* +0x18 */
    void *pfnInternalAllocation;   /* +0x20 */
    void *pfnInternalFree;         /* +0x28 */
} vk_alloc_callbacks_t;
_Static_assert(sizeof(vk_alloc_callbacks_t) == 48U, "VkAllocationCallbacks must be 48B");

typedef struct vk_debug_utils_messenger_ci {
    int32_t     sType;             /* +0x00 = 1000128004 */
    uint32_t    pad0;              /* +0x04 */
    const void *pNext;             /* +0x08 */
    uint32_t    flags;             /* +0x10 */
    uint32_t    messageSeverity;   /* +0x14 */
    uint32_t    messageType;       /* +0x18 */
    uint32_t    pad1;              /* +0x1c */
    void       *pfnUserCallback;   /* +0x20 */
    void       *pUserData;         /* +0x28 */
} vk_debug_utils_messenger_ci_t;
_Static_assert(sizeof(vk_debug_utils_messenger_ci_t) == 48U, "VkDebugUtilsMessengerCreateInfoEXT must be 48B");
_Static_assert(offsetof(vk_debug_utils_messenger_ci_t, pfnUserCallback) == 0x20U, "pfnUserCallback offset");

typedef struct vk_debug_report_cb_ci {
    int32_t     sType;             /* +0x00 = 1000011000 */
    uint32_t    pad0;              /* +0x04 */
    const void *pNext;             /* +0x08 */
    uint32_t    flags;             /* +0x10 */
    uint32_t    pad1;              /* +0x14 */
    void       *pfnCallback;       /* +0x18 */
    void       *pUserData;         /* +0x20 */
} vk_debug_report_cb_ci_t;
_Static_assert(sizeof(vk_debug_report_cb_ci_t) == 40U, "VkDebugReportCallbackCreateInfoEXT must be 40B");
_Static_assert(offsetof(vk_debug_report_cb_ci_t, pfnCallback) == 0x18U, "pfnCallback offset");

typedef struct vk_device_memory_report_ci {
    int32_t     sType;             /* +0x00 = 1000284001 */
    uint32_t    pad0;              /* +0x04 */
    const void *pNext;             /* +0x08 */
    uint32_t    flags;             /* +0x10 */
    uint32_t    pad1;              /* +0x14 */
    void       *pfnUserCallback;   /* +0x18 */
    void       *pUserData;         /* +0x20 */
} vk_device_memory_report_ci_t;
_Static_assert(sizeof(vk_device_memory_report_ci_t) == 40U, "VkDeviceDeviceMemoryReportCreateInfoEXT must be 40B");
_Static_assert(offsetof(vk_device_memory_report_ci_t, pfnUserCallback) == 0x18U, "dmr pfnUserCallback offset");

/* Multi-VkDevice (128 slots) & Multi-VkQueue (256 slots) dispatch tables */
#define MAX_VK_DEVS   128U
#define MAX_VK_QUEUES 256U

typedef struct vk_dev_dispatch {
    VkDevice dev;
    int      used;
    PFN_vkVoidFunction (*GetDeviceProcAddr)(VkDevice, const char *);
    void     (*DestroyDevice)(VkDevice, const void *);
    void     (*GetDeviceQueue)(VkDevice, uint32_t, uint32_t, VkQueue *);
    void     (*GetDeviceQueue2)(VkDevice, const void *, VkQueue *);
    VkResult (*CreateImage)(VkDevice, const void *, const void *, VkImage *);
    void     (*DestroyImage)(VkDevice, VkImage, const void *);
    VkResult (*AllocateMemory)(VkDevice, const void *, const void *, VkDeviceMemory *);
    void     (*FreeMemory)(VkDevice, VkDeviceMemory, const void *);
    VkResult (*CreateSamplerYcbcrConversion)(VkDevice, const void *, const void *, uint64_t *);
    VkResult (*CreateSamplerYcbcrConversionKHR)(VkDevice, const void *, const void *, uint64_t *);
    void     (*DestroySamplerYcbcrConversion)(VkDevice, uint64_t, const void *);
    void     (*DestroySamplerYcbcrConversionKHR)(VkDevice, uint64_t, const void *);
    VkResult (*CreateSemaphore)(VkDevice, const void *, const void *, VkSemaphore *);
    void     (*DestroySemaphore)(VkDevice, VkSemaphore, const void *);
    VkResult (*QueueSubmit)(VkQueue, uint32_t, const vk_submit_info_t *, uint64_t);
    VkResult (*QueueSubmit2)(VkQueue, uint32_t, const vk_submit_info2_t *, uint64_t);
    VkResult (*QueueSubmit2KHR)(VkQueue, uint32_t, const vk_submit_info2_t *, uint64_t);
    VkResult (*GetSemaphoreFdKHR)(VkDevice, const vk_sem_get_fd_info_t *, int *);
    VkResult (*ImportSemaphoreFdKHR)(VkDevice, const vk_import_sem_fd_info_t *);
    VkResult (*ImportFenceFdKHR)(VkDevice, const vk_import_fence_fd_info_t *);
    VkResult (*GetSwapchainUsage2ANDROID)(VkDevice, int32_t, VkFlags, VkFlags, uint64_t *, uint64_t *);
    VkResult (*GetSwapchainUsageANDROID)(VkDevice, int32_t, VkFlags, int *);
    VkResult (*AcquireImageANDROID)(VkDevice, VkImage, int, VkSemaphore, uint64_t);
    VkResult (*QueueSignalReleaseImageANDROID)(VkQueue, uint32_t, const VkSemaphore *, VkImage, int *);
    VkResult (*GetAHBPropsANDROID)(VkDevice, const void *, void *);
    VkResult (*GetMemAHBANDROID)(VkDevice, const vk_mem_get_nb_node_t *, void **);
} vk_dev_dispatch_t;

typedef struct vk_queue_map_entry {
    VkQueue  queue;
    VkDevice dev;
    int      used;
} vk_queue_map_entry_t;

static pthread_rwlock_t g_dev_rwlock = PTHREAD_RWLOCK_INITIALIZER;
static vk_dev_dispatch_t g_devs[MAX_VK_DEVS];
static vk_queue_map_entry_t g_queues[MAX_VK_QUEUES];

static pthread_once_t g_vk_once = PTHREAD_ONCE_INIT;
static dijun_router_decision_t g_vk_dec;
static int g_vk_use_mali = 0;
static int g_vk_test_mock_mode = 0;

static void *g_fb_vk_hdl = NULL;
static VkResult (*g_fb_neg)(uint32_t *) = NULL;
static PFN_vkVoidFunction (*g_fb_gipa)(VkInstance, const char *) = NULL;
static PFN_vkVoidFunction (*g_fb_gppa)(VkInstance, const char *) = NULL;

static dijun_mali_runtime_t *g_vk_rt = NULL;
static bionic_hwvulkan_device_t *g_vkdev = NULL;
static VkResult (*g_mali_enum_inst_ext)(const char *, uint32_t *, void *) = NULL;
static VkResult (*g_mali_create_inst)(const void *, const void *, void **) = NULL;
static PFN_vkVoidFunction (*g_mali_gipa)(void *, const char *) = NULL;

static PFN_vkVoidFunction (*g_raw_GetDeviceProcAddr)(VkDevice, const char *) = NULL;
static VkResult (*g_raw_EnumDevExt)(VkPhysicalDevice, const char *, uint32_t *, vk_ext_prop_t *) = NULL;
static VkResult (*g_raw_CreateDevice)(VkPhysicalDevice, const vk_device_create_info_t *, const void *, VkDevice *) = NULL;
static void (*g_raw_GetPhysDevProps2)(VkPhysicalDevice, void *) = NULL;
static void (*g_raw_GetPhysDevProps2KHR)(VkPhysicalDevice, void *) = NULL;
static VkResult (*g_raw_GetPhysDevImgFmtProps2)(VkPhysicalDevice, const void *, void *) = NULL;
static VkResult (*g_raw_GetPhysDevImgFmtProps2KHR)(VkPhysicalDevice, const void *, void *) = NULL;
static void (*g_raw_DestroyInstance)(VkInstance, const void *) = NULL;
static VkResult (*g_raw_CreateDebugUtilsMessengerEXT)(VkInstance, const vk_debug_utils_messenger_ci_t *, const void *, uint64_t *) = NULL;
static void (*g_raw_DestroyDebugUtilsMessengerEXT)(VkInstance, uint64_t, const void *) = NULL;
static VkResult (*g_raw_CreateDebugReportCallbackEXT)(VkInstance, const vk_debug_report_cb_ci_t *, const void *, uint64_t *) = NULL;
static void (*g_raw_DestroyDebugReportCallbackEXT)(VkInstance, uint64_t, const void *) = NULL;
static void *(*g_vk_test_wrap_host_hook)(void *) = NULL;
static int g_vk_test_wrap_host_override = 0;

#define DIJUN_VK_ICD_EXPORT __attribute__((visibility("default")))

DIJUN_VK_ICD_EXPORT PFN_vkVoidFunction vk_icdGetInstanceProcAddr(VkInstance instance, const char *pName);

#ifdef DIJUN_LAZY_HYBRIS_DLOPEN
static dijun_hybris_api_t g_vk_hybris;
#define VK_HYB_ROUTER_EVAL(a, b, c)              g_vk_hybris.router_eval((a), (b), (c))
#define VK_HYB_ROUTER_MARK_FB(a, b)              do { if (g_vk_hybris.router_mark_fallback) g_vk_hybris.router_mark_fallback((a), (b)); } while (0)
#define VK_HYB_ROUTER_ENGINE_NAME(a)             g_vk_hybris.router_engine_name((a))
#define VK_HYB_ROUTER_BEGIN_MALI(a)              g_vk_hybris.router_begin_mali_init((a))
#define VK_HYB_ROUTER_END_MALI(a, b, c)          g_vk_hybris.router_end_mali_init((a), (b), (c))
#define VK_HYB_ANGLE_TRIAD_RESOLVE(a, b, c, d, e, f, g, h) \
    (g_vk_hybris.angle_triad_resolve_once \
        ? g_vk_hybris.angle_triad_resolve_once((a), (b), (c), (d), (e), (f), (g), (h)) \
        : ((dijun_angle_open_triad((b), (c), (d), (e), (f), (g), (h)) == 0) \
            ? DIJUN_ANGLE_TRIAD_READY \
            : ((a) ? DIJUN_ANGLE_TRIAD_FALLBACK_MALI : DIJUN_ANGLE_TRIAD_FAIL_CLOSED)))
#define VK_HYB_RUNTIME_ACQUIRE(a, b)             g_vk_hybris.mali_runtime_acquire((a), (b))
#define VK_HYB_DLSYM_RAW(a, b, c)                g_vk_hybris.bionic_ns_dlsym_raw((a), (b), (c))
#define VK_HYB_TRAMP_WRAP(a)                     (g_vk_hybris.tramp_wrap_bionic_fn ? g_vk_hybris.tramp_wrap_bionic_fn((a)) : NULL)
#define VK_HYB_TRAMP_WRAP_HOST(a)                (g_vk_hybris.tramp_wrap_host_fn ? g_vk_hybris.tramp_wrap_host_fn((a)) : NULL)
#define VK_HYB_TRACE(cat, code, ...)             do { if (g_vk_hybris.trace_logf) g_vk_hybris.trace_logf((cat), (code), __VA_ARGS__); } while (0)
#define VK_HYB_NH_FROM_OH(a, b)                  g_vk_hybris.ohos_native_handle_from_oh((a), (b))
#define VK_HYB_QUERY_HANDLE_META(a, b)           g_vk_hybris.ohos_query_handle_meta((a), (b))
#define VK_HYB_WRAP_NB(a, b)                     g_vk_hybris.ohos_wrap_native_buffer((a), (b))
#define VK_HYB_UNWRAP_NB(a)                      g_vk_hybris.ohos_unwrap_native_buffer((a))
#define VK_HYB_WSI_LOOKUP(a)                     g_vk_hybris.ohos_wsi_lookup_symbol((a))
#define VK_HYB_USAGE_AND_TO_OH(a)                g_vk_hybris.usage_android_to_ohos((a))
#define VK_HYB_DPU_MOD_OK(a, b)                  g_vk_hybris.dpu_d1p_is_mod_supported((a), (b))
#define VK_HYB_SEM_CREATE(a, b)                  g_vk_hybris.sem_ledger_track_create((a), (b))
#define VK_HYB_SEM_DESTROY(a)                    g_vk_hybris.sem_ledger_track_destroy((a))
#define VK_HYB_SEM_SUBMIT(a, b, c, d)            g_vk_hybris.sem_ledger_on_submit((a), (b), (c), (d))
#define VK_HYB_SEM_EXPORT(a, b, c, d, e)         g_vk_hybris.sem_ledger_export_or_synth_fd((a), (b), (c), (d), (e))
static const dijun_ohos_surface_ops_t *vk_hyb_get_wsi_ops(void) {
    if (!g_vk_hybris.hdl) return NULL;
    const dijun_ohos_surface_ops_t *(*fn)(void) = NULL;
    *(void **)(&fn) = dlsym(g_vk_hybris.hdl, "dijun_ohos_wsi_get_ops");
    return fn ? fn() : NULL;
}
static int vk_mali_devnode_preflight(char *err_buf, size_t err_cap) {
    if (g_vk_hybris.mali_devnode_preflight) {
        return g_vk_hybris.mali_devnode_preflight(err_buf, err_cap);
    }
#if defined(__aarch64__)
    return dijun_inline_mali_devnode_preflight(err_buf, err_cap);
#else
    (void)err_buf;
    (void)err_cap;
    return 0;
#endif
}
#else
#define VK_HYB_ROUTER_EVAL(a, b, c)              dijun_router_eval((a), (b), (c))
#define VK_HYB_ROUTER_MARK_FB(a, b)              dijun_router_mark_fallback((a), (b))
#define VK_HYB_ROUTER_ENGINE_NAME(a)             dijun_router_engine_name((a))
#define VK_HYB_ROUTER_BEGIN_MALI(a)              dijun_router_begin_mali_init((a))
#define VK_HYB_ROUTER_END_MALI(a, b, c)          dijun_router_end_mali_init((a), (b), (c))
#define VK_HYB_ANGLE_TRIAD_RESOLVE(a, b, c, d, e, f, g, h) \
    dijun_angle_triad_resolve_once((a), (b), (c), (d), (e), (f), (g), (h))
#define VK_HYB_RUNTIME_ACQUIRE(a, b)             dijun_mali_runtime_acquire((a), (b))
#define VK_HYB_DLSYM_RAW(a, b, c)                dijun_bionic_ns_dlsym_raw((a), (b), (c))
#define VK_HYB_TRAMP_WRAP(a)                     dijun_tramp_wrap_bionic_fn((a))
#define VK_HYB_TRAMP_WRAP_HOST(a)                dijun_tramp_wrap_host_fn((a))
#define VK_HYB_TRACE(cat, code, ...)             dijun_trace_logf((cat), (code), __VA_ARGS__)
#define VK_HYB_NH_FROM_OH(a, b)                  dijun_ohos_native_handle_from_oh((a), (b))
#define VK_HYB_QUERY_HANDLE_META(a, b)           dijun_ohos_query_handle_meta((a), (b))
#define VK_HYB_WRAP_NB(a, b)                     dijun_ohos_wrap_native_buffer((a), (b))
#define VK_HYB_UNWRAP_NB(a)                      dijun_ohos_unwrap_native_buffer((a))
#define VK_HYB_WSI_LOOKUP(a)                     dijun_ohos_wsi_lookup_symbol((a))
#define VK_HYB_USAGE_AND_TO_OH(a)                dijun_usage_android_to_ohos((a))
#define VK_HYB_DPU_MOD_OK(a, b)                  dijun_dpu_d1p_is_mod_supported((a), (b))
#define VK_HYB_SEM_CREATE(a, b)                  dijun_sem_ledger_track_create((a), (b))
#define VK_HYB_SEM_DESTROY(a)                    dijun_sem_ledger_track_destroy((a))
#define VK_HYB_SEM_SUBMIT(a, b, c, d)            dijun_sem_ledger_on_submit((a), (b), (c), (d))
#define VK_HYB_SEM_EXPORT(a, b, c, d, e)         dijun_sem_ledger_export_or_synth_fd((a), (b), (c), (d), (e))
static const dijun_ohos_surface_ops_t *vk_hyb_get_wsi_ops(void) {
    return dijun_ohos_wsi_get_ops();
}
static int vk_mali_devnode_preflight(char *err_buf, size_t err_cap) {
    return dijun_mali_devnode_preflight(err_buf, err_cap);
}
#endif

static void *wrap_vk_fn_if_needed(void *raw) {
    if (!raw) return NULL;
    if (g_vk_test_mock_mode) return raw;
    return VK_HYB_TRAMP_WRAP(raw);
}

static void *vk_wrap_host_callback(void *raw_host_fn) {
    if (!raw_host_fn) return NULL;
    if (g_vk_test_mock_mode && __atomic_load_n(&g_vk_test_wrap_host_override, __ATOMIC_ACQUIRE)) {
        void *(*hook)(void *) = __atomic_load_n(&g_vk_test_wrap_host_hook, __ATOMIC_ACQUIRE);
        return hook ? hook(raw_host_fn) : NULL;
    }
    return VK_HYB_TRAMP_WRAP_HOST(raw_host_fn);
}

/* Clone VkAllocationCallbacks on stack and wrap all non-NULL host function pointers
 * through the Bionic->Host TPIDR_EL0 trampoline pool.
 * Returns 0 on success (with *out_alloc == NULL if input alloc == NULL, else storage),
 * or -1 if any non-NULL callback failed to wrap (strict Fail-Closed). */
static int vk_wrap_allocator_callbacks(const void *alloc,
                                       vk_alloc_callbacks_t *storage,
                                       const void **out_alloc) {
    if (!out_alloc) return -1;
    if (!alloc) {
        *out_alloc = NULL;
        return 0;
    }
    if (!storage) {
        *out_alloc = NULL;
        return -1;
    }
    *storage = *(const vk_alloc_callbacks_t *)alloc;
    void **ptrs[5] = {
        &storage->pfnAllocation,
        &storage->pfnReallocation,
        &storage->pfnFree,
        &storage->pfnInternalAllocation,
        &storage->pfnInternalFree,
    };
    for (size_t i = 0; i < 5U; ++i) {
        if (*ptrs[i] != NULL) {
            void *w = vk_wrap_host_callback(*ptrs[i]);
            if (!w) {
                VK_HYB_TRACE("VK_ALLOC", -1, "Fail-Closed: wrap VkAllocationCallbacks[%zu] returned NULL", i);
                *out_alloc = NULL;
                return -1;
            }
            *ptrs[i] = w;
        }
    }
    *out_alloc = storage;
    return 0;
}

static int lookup_dev_dispatch(VkDevice dev, vk_dev_dispatch_t *out) {
    if (!dev || !out) return 0;
    int found = 0;
    pthread_rwlock_rdlock(&g_dev_rwlock);
    for (size_t i = 0; i < MAX_VK_DEVS; ++i) {
        if (g_devs[i].used && g_devs[i].dev == dev) {
            *out = g_devs[i];
            found = 1;
            break;
        }
    }
    /* Fallback to first active device only if caller passed an unwrapped sub-dispatch handle */
    if (!found) {
        for (size_t i = 0; i < MAX_VK_DEVS; ++i) {
            if (g_devs[i].used) {
                *out = g_devs[i];
                found = 1;
                break;
            }
        }
    }
    pthread_rwlock_unlock(&g_dev_rwlock);
    return found;
}

static int lookup_queue_dispatch(VkQueue q, vk_dev_dispatch_t *out) {
    if (!q || !out) return 0;
    int found = 0;
    pthread_rwlock_rdlock(&g_dev_rwlock);
    VkDevice owner = NULL;
    for (size_t i = 0; i < MAX_VK_QUEUES; ++i) {
        if (g_queues[i].used && g_queues[i].queue == q) {
            owner = g_queues[i].dev;
            break;
        }
    }
    if (owner) {
        for (size_t i = 0; i < MAX_VK_DEVS; ++i) {
            if (g_devs[i].used && g_devs[i].dev == owner) {
                *out = g_devs[i];
                found = 1;
                break;
            }
        }
    }
    if (!found) {
        for (size_t i = 0; i < MAX_VK_DEVS; ++i) {
            if (g_devs[i].used) {
                *out = g_devs[i];
                found = 1;
                break;
            }
        }
    }
    pthread_rwlock_unlock(&g_dev_rwlock);
    return found;
}

static void register_queue_owner(VkDevice dev, VkQueue q) {
    if (!dev || !q) return;
    pthread_rwlock_wrlock(&g_dev_rwlock);
    int free_idx = -1;
    for (size_t i = 0; i < MAX_VK_QUEUES; ++i) {
        if (g_queues[i].used && g_queues[i].queue == q) {
            g_queues[i].dev = dev;
            pthread_rwlock_unlock(&g_dev_rwlock);
            return;
        }
        if (!g_queues[i].used && free_idx < 0) {
            free_idx = (int)i;
        }
    }
    if (free_idx >= 0) {
        g_queues[free_idx].queue = q;
        g_queues[free_idx].dev = dev;
        g_queues[free_idx].used = 1;
    }
    pthread_rwlock_unlock(&g_dev_rwlock);
}

static void load_fallback_vk(const char *why) {
    if (why && why[0]) {
        VK_HYB_ROUTER_MARK_FB(&g_vk_dec, why);
    }
    void *h = dijun_open_panvk_fallback_so(
        "DIJUN_VK_FALLBACK_PATH",
        DIJUN_VK_FALLBACK_DEFAULT,
        "libvulkan_panfrost_fallback.so",
        "/vendor/lib64/libvulkan_panfrost.so",
        "vk_icdGetInstanceProcAddr",
        (const void *)vk_icdGetInstanceProcAddr);
    if (!h) {
        VK_HYB_TRACE("VK_FB", -1, "dlopen fallback Vulkan ICD unavailable");
        return;
    }
    PFN_vkVoidFunction (*gipa)(VkInstance, const char *) = NULL;
    *(void **)(&gipa) = dlsym(h, "vk_icdGetInstanceProcAddr");
    if (!gipa) {
        dlclose(h);
        VK_HYB_TRACE("VK_FB", -1, "fallback Vulkan ICD missing vk_icdGetInstanceProcAddr");
        return;
    }
    g_fb_vk_hdl = h;
    g_vk_use_mali = 0;
    *(void **)(&g_fb_neg) = dlsym(h, "vk_icdNegotiateLoaderICDInterfaceVersion");
    g_fb_gipa = gipa;
    *(void **)(&g_fb_gppa) = dlsym(h, "vk_icdGetPhysicalDeviceProcAddr");
}

static int load_angle_vk_icd(int auto_fallback_allowed, char *reason_out, size_t reason_cap) {
    void *vk_h = NULL;
    void *gles_h = NULL;
    void *egl_h = NULL;
    /* P0-2: Share the exact process-level atomic triad latch with EGL & GLES. */
    int st = VK_HYB_ANGLE_TRIAD_RESOLVE(auto_fallback_allowed,
                                        "vk_icdGetInstanceProcAddr",
                                        (const void *)vk_icdGetInstanceProcAddr,
                                        &vk_h, &gles_h, &egl_h,
                                        reason_out, reason_cap);
    if (st != DIJUN_ANGLE_TRIAD_READY || !vk_h) {
        return st;
    }
    PFN_vkVoidFunction (*gipa)(VkInstance, const char *) = NULL;
    *(void **)(&gipa) = dlsym(vk_h, "vk_icdGetInstanceProcAddr");
    if (!gipa) {
        if (reason_out && reason_cap) {
            snprintf(reason_out, reason_cap, "angle_vk_icd_gipa_missing");
        }
        return auto_fallback_allowed
            ? DIJUN_ANGLE_TRIAD_FALLBACK_MALI
            : DIJUN_ANGLE_TRIAD_FAIL_CLOSED;
    }
    g_fb_vk_hdl = vk_h;
    g_vk_use_mali = 0;
    *(void **)(&g_fb_neg) = dlsym(vk_h, "vk_icdNegotiateLoaderICDInterfaceVersion");
    g_fb_gipa = gipa;
    *(void **)(&g_fb_gppa) = dlsym(vk_h, "vk_icdGetPhysicalDeviceProcAddr");
    return DIJUN_ANGLE_TRIAD_READY;
}

static void init_vk_dual_once(void) {
    if (g_vk_test_mock_mode) return;
#ifdef DIJUN_LAZY_HYBRIS_DLOPEN
    void *hybris_h = dijun_hybris_lazy_dlopen();
    if (!hybris_h || dijun_hybris_api_bind(hybris_h, &g_vk_hybris, 0, 1) != 0) {
        /* isolated_gpu / /data/vendor absent: silent lossless PanVK passthrough */
        load_fallback_vk(NULL);
        return;
    }
#endif
    VK_HYB_ROUTER_EVAL(NULL, NULL, &g_vk_dec);
    VK_HYB_TRACE("VK_INIT", (int32_t)g_vk_dec.selected_engine,
                 "proc=%s engine=%s reason=%s",
                 g_vk_dec.proc_name,
                 VK_HYB_ROUTER_ENGINE_NAME(g_vk_dec.selected_engine),
                 g_vk_dec.reason);

    if (g_vk_dec.selected_engine == DIJUN_ENGINE_PANVK_FALLBACK) {
        load_fallback_vk(NULL);
        return;
    }

    if (g_vk_dec.selected_engine == DIJUN_ENGINE_ANGLE_PANVK) {
        char areason[64] = {0};
        int ast = load_angle_vk_icd(g_vk_dec.auto_fallback_allowed, areason, sizeof(areason));
        if (ast == DIJUN_ANGLE_TRIAD_READY) {
            VK_HYB_TRACE("VK_INIT", (int32_t)DIJUN_ENGINE_ANGLE_PANVK, "angle_panvk_icd_ready");
            return;
        }
        if (ast == DIJUN_ANGLE_TRIAD_FALLBACK_MALI || g_vk_dec.auto_fallback_allowed) {
            g_vk_dec.selected_engine = DIJUN_ENGINE_MALI_HYBRIS;
            g_vk_dec.fallback_triggered = 1;
            g_vk_dec.auto_fallback_allowed = 0; /* single-hop angle -> mali only */
            snprintf(g_vk_dec.reason, sizeof(g_vk_dec.reason), "fallback_mali:%s",
                     areason[0] ? areason : "angle_vk_load_failed");
            VK_HYB_TRACE("VK_ANGLE_FB", 0, "reason=%s action=fallback_mali",
                         areason[0] ? areason : "angle_vk_load_failed");
            /* Fall through directly to Mali HMI initialization below */
        } else {
            VK_HYB_TRACE("VK_ANGLE_FAIL", -1, "reason=%s action=fail_closed",
                         areason[0] ? areason : "angle_vk_load_failed");
            return;
        }
    }

    if (VK_HYB_ROUTER_BEGIN_MALI(&g_vk_dec) != 0) {
        load_fallback_vk(NULL);
        return;
    }

    char err[256] = {};
    dijun_mali_runtime_t *rt = VK_HYB_RUNTIME_ACQUIRE(err, sizeof(err));
    if (!rt) {
        VK_HYB_TRACE("VK_INIT", -1, "mali_runtime_acquire failed: %s",
                     err[0] ? err : "mali_runtime_acquire_failed");
        if (g_vk_dec.fallback_triggered) {
            VK_HYB_TRACE("VK_ANGLE_FB", -1, "mali_fallback_acquire_failed action=fail_closed");
            return;
        }
        if (g_vk_dec.auto_fallback_allowed) {
            VK_HYB_ROUTER_END_MALI(&g_vk_dec, 0, err[0] ? err : "mali_runtime_acquire_failed");
            load_fallback_vk(NULL);
        } else {
            VK_HYB_ROUTER_END_MALI(&g_vk_dec, 0, "mali_only_acquire_failed");
        }
        return;
    }
    bionic_hwvulkan_module_t *hmi =
        (bionic_hwvulkan_module_t *)VK_HYB_DLSYM_RAW(rt->ns, rt->mali_dso, "HMI");
    if (!hmi || hmi->tag != BIONIC_HWVULKAN_MODULE_TAG || !hmi->methods || !hmi->methods->open) {
        if (g_vk_dec.auto_fallback_allowed) {
            VK_HYB_ROUTER_END_MALI(&g_vk_dec, 0, "invalid_mali_hmi");
            load_fallback_vk(NULL);
        }
        return;
    }
    int (*wrapped_open)(const void *, const char *, void **) =
        (int (*)(const void *, const char *, void **))VK_HYB_TRAMP_WRAP((void *)hmi->methods->open);
    bionic_hwvulkan_device_t *vkdev = NULL;
    if (!wrapped_open || wrapped_open(hmi, BIONIC_HWVULKAN_DEVICE_0, (void **)&vkdev) != 0 || !vkdev) {
        if (g_vk_dec.auto_fallback_allowed) {
            VK_HYB_ROUTER_END_MALI(&g_vk_dec, 0, "mali_hmi_open_vk0_failed");
            load_fallback_vk(NULL);
        }
        return;
    }
    g_vk_rt = rt;
    g_vkdev = vkdev;
    g_mali_enum_inst_ext = (VkResult (*)(const char *, uint32_t *, void *))
        VK_HYB_TRAMP_WRAP((void *)vkdev->EnumerateInstanceExtensionProperties);
    g_mali_create_inst = (VkResult (*)(const void *, const void *, void **))
        VK_HYB_TRAMP_WRAP((void *)vkdev->CreateInstance);
    g_mali_gipa = (PFN_vkVoidFunction (*)(void *, const char *))
        VK_HYB_TRAMP_WRAP((void *)vkdev->GetInstanceProcAddr);
    if (!g_mali_gipa) {
        if (g_vk_dec.auto_fallback_allowed) {
            VK_HYB_ROUTER_END_MALI(&g_vk_dec, 0, "mali_hmi_missing_gipa");
            load_fallback_vk(NULL);
        }
        return;
    }
    g_vk_use_mali = 1;
}

static void ensure_vk_init(void) {
    if (g_vk_test_mock_mode) return;
    pthread_once(&g_vk_once, init_vk_dual_once);
}

static VkResult wrapped_EnumInstExt(const char *layer, uint32_t *count, vk_ext_prop_t *props) {
    if (!g_mali_enum_inst_ext || !count) return VK_ERROR_INITIALIZATION_FAILED;
    if (!props) {
        VkResult rc = g_mali_enum_inst_ext(layer, count, NULL);
        if (rc == VK_SUCCESS) (*count) += 1U;
        return rc;
    }
    uint32_t cap = *count;
    uint32_t sub = cap > 0 ? cap - 1U : 0U;
    VkResult rc = g_mali_enum_inst_ext(layer, &sub, cap > 0 ? props : NULL);
    int has_ohos_surf = 0;
    for (uint32_t i = 0; i < sub && i < cap; ++i) {
        if (strcmp(props[i].extensionName, "VK_OHOS_surface") == 0) {
            has_ohos_surf = 1;
            break;
        }
    }
    if (!has_ohos_surf && sub < cap) {
        snprintf(props[sub].extensionName, sizeof(props[sub].extensionName), "VK_OHOS_surface");
        props[sub].specVersion = 1U;
        sub++;
    }
    *count = sub;
    return rc;
}

typedef struct pnext_patch_ctx pnext_patch_ctx_t;
static const void *translate_pnext_ohos_to_android(const void *pnext, pnext_patch_ctx_t *ctx);
static void patch_ctx_sync_out_and_cleanup(pnext_patch_ctx_t *ctx);

static VkResult wrapped_CreateInstance(const vk_inst_create_info_t *ci, const void *alloc, void **inst);

static void wrapped_DestroyInstance(VkInstance inst, const void *alloc) {
    void (*fn)(VkInstance, const void *) = __atomic_load_n(&g_raw_DestroyInstance, __ATOMIC_ACQUIRE);
    if (!fn) return;
    vk_alloc_callbacks_t local_alloc;
    const void *safe_alloc = NULL;
    if (vk_wrap_allocator_callbacks(alloc, &local_alloc, &safe_alloc) != 0) {
        safe_alloc = NULL;
    }
    fn(inst, safe_alloc);
}

static VkResult wrapped_CreateDebugUtilsMessengerEXT(VkInstance inst,
                                                     const vk_debug_utils_messenger_ci_t *ci,
                                                     const void *alloc,
                                                     uint64_t *out_messenger) {
    VkResult (*fn)(VkInstance, const vk_debug_utils_messenger_ci_t *, const void *, uint64_t *) =
        __atomic_load_n(&g_raw_CreateDebugUtilsMessengerEXT, __ATOMIC_ACQUIRE);
    if (!fn) return VK_ERROR_EXTENSION_NOT_PRESENT;
    if (!ci) return VK_ERROR_INITIALIZATION_FAILED;
    vk_alloc_callbacks_t local_alloc;
    const void *safe_alloc = NULL;
    if (vk_wrap_allocator_callbacks(alloc, &local_alloc, &safe_alloc) != 0) {
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    }
    vk_debug_utils_messenger_ci_t local_ci = *ci;
    if (local_ci.pfnUserCallback) {
        void *w = vk_wrap_host_callback(local_ci.pfnUserCallback);
        if (!w) {
            VK_HYB_TRACE("VK_DBG", -1, "Fail-Closed: wrap vkCreateDebugUtilsMessengerEXT callback returned NULL");
            return VK_ERROR_OUT_OF_HOST_MEMORY;
        }
        local_ci.pfnUserCallback = w;
    }
    return fn(inst, &local_ci, safe_alloc, out_messenger);
}

static void wrapped_DestroyDebugUtilsMessengerEXT(VkInstance inst, uint64_t messenger, const void *alloc) {
    void (*fn)(VkInstance, uint64_t, const void *) =
        __atomic_load_n(&g_raw_DestroyDebugUtilsMessengerEXT, __ATOMIC_ACQUIRE);
    if (!fn) return;
    vk_alloc_callbacks_t local_alloc;
    const void *safe_alloc = NULL;
    if (vk_wrap_allocator_callbacks(alloc, &local_alloc, &safe_alloc) != 0) {
        safe_alloc = NULL;
    }
    fn(inst, messenger, safe_alloc);
}

static VkResult wrapped_CreateDebugReportCallbackEXT(VkInstance inst,
                                                     const vk_debug_report_cb_ci_t *ci,
                                                     const void *alloc,
                                                     uint64_t *out_cb) {
    VkResult (*fn)(VkInstance, const vk_debug_report_cb_ci_t *, const void *, uint64_t *) =
        __atomic_load_n(&g_raw_CreateDebugReportCallbackEXT, __ATOMIC_ACQUIRE);
    if (!fn) return VK_ERROR_EXTENSION_NOT_PRESENT;
    if (!ci) return VK_ERROR_INITIALIZATION_FAILED;
    vk_alloc_callbacks_t local_alloc;
    const void *safe_alloc = NULL;
    if (vk_wrap_allocator_callbacks(alloc, &local_alloc, &safe_alloc) != 0) {
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    }
    vk_debug_report_cb_ci_t local_ci = *ci;
    if (local_ci.pfnCallback) {
        void *w = vk_wrap_host_callback(local_ci.pfnCallback);
        if (!w) {
            VK_HYB_TRACE("VK_DBG", -1, "Fail-Closed: wrap vkCreateDebugReportCallbackEXT callback returned NULL");
            return VK_ERROR_OUT_OF_HOST_MEMORY;
        }
        local_ci.pfnCallback = w;
    }
    return fn(inst, &local_ci, safe_alloc, out_cb);
}

static void wrapped_DestroyDebugReportCallbackEXT(VkInstance inst, uint64_t cb, const void *alloc) {
    void (*fn)(VkInstance, uint64_t, const void *) =
        __atomic_load_n(&g_raw_DestroyDebugReportCallbackEXT, __ATOMIC_ACQUIRE);
    if (!fn) return;
    vk_alloc_callbacks_t local_alloc;
    const void *safe_alloc = NULL;
    if (vk_wrap_allocator_callbacks(alloc, &local_alloc, &safe_alloc) != 0) {
        safe_alloc = NULL;
    }
    fn(inst, cb, safe_alloc);
}

DIJUN_VK_ICD_EXPORT PFN_vkVoidFunction vk_icdGetInstanceProcAddr(VkInstance instance, const char *pName);

static PFN_vkVoidFunction mali_gipa_wrapped(VkInstance inst, const char *name) {
    if (!name) return NULL;
    if (strcmp(name, "vkGetInstanceProcAddr") == 0) {
        return (PFN_vkVoidFunction)(void *)vk_icdGetInstanceProcAddr;
    }
    if (strcmp(name, "vkEnumerateInstanceExtensionProperties") == 0) {
        return g_mali_enum_inst_ext ? (PFN_vkVoidFunction)(void *)wrapped_EnumInstExt : NULL;
    }
    if (strcmp(name, "vkCreateInstance") == 0) {
        return g_mali_create_inst ? (PFN_vkVoidFunction)(void *)wrapped_CreateInstance : NULL;
    }
    if (strcmp(name, "vkDestroyInstance") == 0) {
        void (*fn)(VkInstance, const void *) = __atomic_load_n(&g_raw_DestroyInstance, __ATOMIC_ACQUIRE);
        if (!fn && g_mali_gipa) {
            void *raw = (void *)g_mali_gipa(inst, name);
            if (!raw) return NULL;
            fn = (void (*)(VkInstance, const void *))wrap_vk_fn_if_needed(raw);
            if (!fn) return NULL;
            __atomic_store_n(&g_raw_DestroyInstance, fn, __ATOMIC_RELEASE);
        }
        return fn ? (PFN_vkVoidFunction)(void *)wrapped_DestroyInstance : NULL;
    }
    if (strcmp(name, "vkCreateDebugUtilsMessengerEXT") == 0) {
        VkResult (*fn)(VkInstance, const vk_debug_utils_messenger_ci_t *, const void *, uint64_t *) =
            __atomic_load_n(&g_raw_CreateDebugUtilsMessengerEXT, __ATOMIC_ACQUIRE);
        if (!fn && g_mali_gipa) {
            void *raw = (void *)g_mali_gipa(inst, name);
            if (!raw) return NULL;
            fn = (VkResult (*)(VkInstance, const vk_debug_utils_messenger_ci_t *, const void *, uint64_t *))
                wrap_vk_fn_if_needed(raw);
            if (!fn) return NULL;
            __atomic_store_n(&g_raw_CreateDebugUtilsMessengerEXT, fn, __ATOMIC_RELEASE);
        }
        return fn ? (PFN_vkVoidFunction)(void *)wrapped_CreateDebugUtilsMessengerEXT : NULL;
    }
    if (strcmp(name, "vkDestroyDebugUtilsMessengerEXT") == 0) {
        void (*fn)(VkInstance, uint64_t, const void *) =
            __atomic_load_n(&g_raw_DestroyDebugUtilsMessengerEXT, __ATOMIC_ACQUIRE);
        if (!fn && g_mali_gipa) {
            void *raw = (void *)g_mali_gipa(inst, name);
            if (!raw) return NULL;
            fn = (void (*)(VkInstance, uint64_t, const void *))wrap_vk_fn_if_needed(raw);
            if (!fn) return NULL;
            __atomic_store_n(&g_raw_DestroyDebugUtilsMessengerEXT, fn, __ATOMIC_RELEASE);
        }
        return fn ? (PFN_vkVoidFunction)(void *)wrapped_DestroyDebugUtilsMessengerEXT : NULL;
    }
    if (strcmp(name, "vkCreateDebugReportCallbackEXT") == 0) {
        VkResult (*fn)(VkInstance, const vk_debug_report_cb_ci_t *, const void *, uint64_t *) =
            __atomic_load_n(&g_raw_CreateDebugReportCallbackEXT, __ATOMIC_ACQUIRE);
        if (!fn && g_mali_gipa) {
            void *raw = (void *)g_mali_gipa(inst, name);
            if (!raw) return NULL;
            fn = (VkResult (*)(VkInstance, const vk_debug_report_cb_ci_t *, const void *, uint64_t *))
                wrap_vk_fn_if_needed(raw);
            if (!fn) return NULL;
            __atomic_store_n(&g_raw_CreateDebugReportCallbackEXT, fn, __ATOMIC_RELEASE);
        }
        return fn ? (PFN_vkVoidFunction)(void *)wrapped_CreateDebugReportCallbackEXT : NULL;
    }
    if (strcmp(name, "vkDestroyDebugReportCallbackEXT") == 0) {
        void (*fn)(VkInstance, uint64_t, const void *) =
            __atomic_load_n(&g_raw_DestroyDebugReportCallbackEXT, __ATOMIC_ACQUIRE);
        if (!fn && g_mali_gipa) {
            void *raw = (void *)g_mali_gipa(inst, name);
            if (!raw) return NULL;
            fn = (void (*)(VkInstance, uint64_t, const void *))wrap_vk_fn_if_needed(raw);
            if (!fn) return NULL;
            __atomic_store_n(&g_raw_DestroyDebugReportCallbackEXT, fn, __ATOMIC_RELEASE);
        }
        return fn ? (PFN_vkVoidFunction)(void *)wrapped_DestroyDebugReportCallbackEXT : NULL;
    }
    if (!g_mali_gipa) return NULL;
    void *raw = (void *)g_mali_gipa(inst, name);
    return (PFN_vkVoidFunction)wrap_vk_fn_if_needed(raw);
}

/* =========================================================================
 * Warning 1: const-safe, zero-caller-mutation, zero-truncation pNext bridge
 * - Returns original pnext untouched (zero copy/alloc) when no node needs
 *   OHOS->Android translation.
 * - Never casts away const to write into caller nodes (safe on PROT_READ).
 * - Preserves unknown extension nodes in the tail by direct pointer link,
 *   and safely clones full readable span (up to 512B, guard-page safe) for
 *   any unknown prefix node preceding an OHOS node so 128B+ structs are
 *   never truncated to 16B!
 * ========================================================================= */

#define MAX_PATCH_PNEXT   16U
#define PNEXT_SLOT_CAP    512U

typedef struct pnext_patch_ctx {
    uint8_t                   nodes[MAX_PATCH_PNEXT][PNEXT_SLOT_CAP];
    void                     *writable_orig_out[MAX_PATCH_PNEXT];
    int32_t                   orig_stype[MAX_PATCH_PNEXT];
    size_t                    node_sz[MAX_PATCH_PNEXT];
    size_t                    node_cnt;
    bionic_AHardwareBuffer_t *ahbs[MAX_PATCH_PNEXT];
    size_t                    ahb_cnt;
    bionic_AHardwareBuffer_t *native_buf_ahb;
    size_t                    native_buf_ahb_idx;
    int                       has_native_buf_ahb;
    int                       translate_failed;
} pnext_patch_ctx_t;

/* =========================================================================
 * P1-A1: Retain wrapped VkNativeBufferOHOS AHB (and its dup'd dmabuf_fd)
 * for the full VkImage lifetime so Mali's dev->crc_cache (Transaction
 * Elimination 16x16 CRC buffer keyed by (PLANE_FDS dmabuf_fd, offset))
 * never aliases distinct swapchain images onto a recycled fd number.
 * ========================================================================= */
typedef struct vk_img_ahb_entry {
    VkDevice                  dev;
    VkImage                   img;
    bionic_AHardwareBuffer_t *ahb;
} vk_img_ahb_entry_t;

static pthread_mutex_t     g_vk_img_ahb_mu  = PTHREAD_MUTEX_INITIALIZER;
static vk_img_ahb_entry_t *g_vk_img_ahb_tbl = NULL;
static size_t              g_vk_img_ahb_cnt = 0U;
static size_t              g_vk_img_ahb_cap = 0U;

static void vk_img_ahb_drop_ref(bionic_AHardwareBuffer_t *ahb) {
    if (!ahb) return;
    void (*ahb_rel)(bionic_AHardwareBuffer_t *) =
        (void (*)(bionic_AHardwareBuffer_t *))VK_HYB_WSI_LOOKUP("AHardwareBuffer_release");
    if (ahb_rel) ahb_rel(ahb);
}

static int vk_img_ahb_retain(VkDevice dev, VkImage img, bionic_AHardwareBuffer_t *ahb) {
    if (!dev || !img || !ahb) return -1;
    bionic_AHardwareBuffer_t *replaced = NULL;
    int rc = 0;
    pthread_mutex_lock(&g_vk_img_ahb_mu);
    for (size_t i = 0; i < g_vk_img_ahb_cnt; ++i) {
        if (g_vk_img_ahb_tbl[i].dev == dev && g_vk_img_ahb_tbl[i].img == img) {
            replaced = g_vk_img_ahb_tbl[i].ahb;
            g_vk_img_ahb_tbl[i].ahb = ahb;
            pthread_mutex_unlock(&g_vk_img_ahb_mu);
            if (replaced && replaced != ahb) vk_img_ahb_drop_ref(replaced);
            return 0;
        }
    }
    if (g_vk_img_ahb_cnt >= g_vk_img_ahb_cap) {
        size_t next_cap = g_vk_img_ahb_cap ? (g_vk_img_ahb_cap * 2U) : 64U;
        if (next_cap > 16384U) {
            rc = -1;
        } else {
            vk_img_ahb_entry_t *next_tbl = (vk_img_ahb_entry_t *)realloc(
                g_vk_img_ahb_tbl, next_cap * sizeof(*next_tbl));
            if (!next_tbl) {
                rc = -1;
            } else {
                g_vk_img_ahb_tbl = next_tbl;
                g_vk_img_ahb_cap = next_cap;
            }
        }
    }
    if (rc == 0) {
        g_vk_img_ahb_tbl[g_vk_img_ahb_cnt].dev = dev;
        g_vk_img_ahb_tbl[g_vk_img_ahb_cnt].img = img;
        g_vk_img_ahb_tbl[g_vk_img_ahb_cnt].ahb = ahb;
        g_vk_img_ahb_cnt++;
    }
    pthread_mutex_unlock(&g_vk_img_ahb_mu);
    return rc;
}

static bionic_AHardwareBuffer_t *vk_img_ahb_detach_for_image(VkDevice dev, VkImage img) {
    if (!dev || !img) return NULL;
    bionic_AHardwareBuffer_t *ahb = NULL;
    pthread_mutex_lock(&g_vk_img_ahb_mu);
    for (size_t i = 0; i < g_vk_img_ahb_cnt; ++i) {
        if (g_vk_img_ahb_tbl[i].dev == dev && g_vk_img_ahb_tbl[i].img == img) {
            ahb = g_vk_img_ahb_tbl[i].ahb;
            g_vk_img_ahb_cnt--;
            if (i < g_vk_img_ahb_cnt) {
                g_vk_img_ahb_tbl[i] = g_vk_img_ahb_tbl[g_vk_img_ahb_cnt];
            }
            break;
        }
    }
    if (g_vk_img_ahb_cnt == 0U && g_vk_img_ahb_tbl != NULL) {
        free(g_vk_img_ahb_tbl);
        g_vk_img_ahb_tbl = NULL;
        g_vk_img_ahb_cap = 0U;
    }
    pthread_mutex_unlock(&g_vk_img_ahb_mu);
    return ahb;
}

static size_t vk_img_ahb_detach_for_device(VkDevice dev,
                                           bionic_AHardwareBuffer_t **stack_buf,
                                           size_t stack_cap,
                                           bionic_AHardwareBuffer_t ***out_heap) {
    if (out_heap) *out_heap = NULL;
    if (!dev) return 0U;
    size_t match_cnt = 0U;
    bionic_AHardwareBuffer_t **dst = stack_buf;
    bionic_AHardwareBuffer_t **heap_buf = NULL;

    pthread_mutex_lock(&g_vk_img_ahb_mu);
    for (size_t i = 0; i < g_vk_img_ahb_cnt; ++i) {
        if (g_vk_img_ahb_tbl[i].dev == dev) match_cnt++;
    }
    if (match_cnt == 0U) {
        pthread_mutex_unlock(&g_vk_img_ahb_mu);
        return 0U;
    }
    if (match_cnt > stack_cap) {
        heap_buf = (bionic_AHardwareBuffer_t **)malloc(match_cnt * sizeof(*heap_buf));
        if (heap_buf) {
            dst = heap_buf;
        } else {
            /* OOM fallback: detach up to stack_cap now; post-destroy loop drains any remainder */
            match_cnt = stack_cap;
        }
    }
    size_t out_n = 0U;
    for (size_t i = 0; i < g_vk_img_ahb_cnt && out_n < match_cnt; ) {
        if (g_vk_img_ahb_tbl[i].dev == dev) {
            dst[out_n++] = g_vk_img_ahb_tbl[i].ahb;
            g_vk_img_ahb_cnt--;
            if (i < g_vk_img_ahb_cnt) {
                g_vk_img_ahb_tbl[i] = g_vk_img_ahb_tbl[g_vk_img_ahb_cnt];
            }
        } else {
            ++i;
        }
    }
    if (g_vk_img_ahb_cnt == 0U && g_vk_img_ahb_tbl != NULL) {
        free(g_vk_img_ahb_tbl);
        g_vk_img_ahb_tbl = NULL;
        g_vk_img_ahb_cap = 0U;
    }
    pthread_mutex_unlock(&g_vk_img_ahb_mu);
    if (out_heap) *out_heap = heap_buf;
    return out_n;
}

static void vk_img_ahb_release_for_device(VkDevice dev) {
    if (!dev) return;
    bionic_AHardwareBuffer_t *stack_batch[64];
    for (;;) {
        size_t batch_cnt = vk_img_ahb_detach_for_device(dev, stack_batch, 64U, NULL);
        if (batch_cnt == 0U) break;
        for (size_t i = 0; i < batch_cnt; ++i) {
            vk_img_ahb_drop_ref(stack_batch[i]);
        }
    }
}

static int pnext_node_needs_translation(const vk_const_hdr_t *n) {
    if (!n) return 0;
    switch (n->sType) {
    case VK_STYPE_NATIVE_BUFFER_OHOS:
    case VK_STYPE_SWAPCHAIN_IMAGE_CREATE_INFO_OHOS:
    case VK_STYPE_PHYS_DEV_PRESENTATION_PROPS_OHOS:
    case VK_STYPE_NATIVE_BUFFER_USAGE_OHOS:
    case VK_STYPE_NATIVE_BUFFER_PROPERTIES_OHOS:
    case VK_STYPE_NATIVE_BUFFER_FORMAT_PROPS_OHOS:
    case VK_STYPE_IMPORT_NATIVE_BUFFER_INFO_OHOS:
    case VK_STYPE_MEMORY_GET_NATIVE_BUFFER_INFO_OHOS:
    case VK_STYPE_EXTERNAL_FORMAT_OHOS:
        return 1;
    case VK_STYPE_EXTERNAL_MEMORY_IMAGE_CREATE_INFO:
    case VK_STYPE_EXTERNAL_MEMORY_ALLOCATE_INFO:
    case VK_STYPE_PHYS_DEV_EXT_IMAGE_FORMAT_INFO: {
        const vk_ext_mem_create_node_t *em = (const vk_ext_mem_create_node_t *)n;
        return (em->handleTypes & (VK_EXT_MEM_HANDLE_OHOS_NB | VK_EXT_MEM_HANDLE_OH_NB)) != 0;
    }
    case VK_STYPE_DEBUG_UTILS_MESSENGER_CREATE_INFO_EXT: {
        const vk_debug_utils_messenger_ci_t *du = (const vk_debug_utils_messenger_ci_t *)n;
        return du->pfnUserCallback != NULL;
    }
    case VK_STYPE_DEBUG_REPORT_CALLBACK_CREATE_INFO_EXT: {
        const vk_debug_report_cb_ci_t *dr = (const vk_debug_report_cb_ci_t *)n;
        return dr->pfnCallback != NULL;
    }
    case VK_STYPE_DEVICE_DEVICE_MEMORY_REPORT_CREATE_INFO_EXT: {
        const vk_device_memory_report_ci_t *dm = (const vk_device_memory_report_ci_t *)n;
        return dm->pfnUserCallback != NULL;
    }
    default:
        return 0;
    }
}

static size_t known_vk_struct_size(int32_t sType) {
    switch (sType) {
    case VK_STYPE_NATIVE_BUFFER_OHOS:                  return sizeof(vk_native_buffer_ohos_in_t);
    case VK_STYPE_NATIVE_BUFFER_FORMAT_PROPS_OHOS:     return sizeof(vk_nb_format_props_t);
    case VK_STYPE_NATIVE_BUFFER_PROPERTIES_OHOS:       return 32U;
    case VK_STYPE_NATIVE_BUFFER_USAGE_OHOS:            return 24U;
    case VK_STYPE_EXTERNAL_FORMAT_OHOS:                return 24U;
    case VK_STYPE_IMPORT_NATIVE_BUFFER_INFO_OHOS:      return sizeof(vk_import_nb_node_t);
    case VK_STYPE_MEMORY_GET_NATIVE_BUFFER_INFO_OHOS:  return sizeof(vk_mem_get_nb_node_t);
    case VK_STYPE_EXTERNAL_MEMORY_IMAGE_CREATE_INFO:   return sizeof(vk_ext_mem_create_node_t);
    case VK_STYPE_EXTERNAL_MEMORY_ALLOCATE_INFO:       return sizeof(vk_ext_mem_create_node_t);
    case VK_STYPE_PHYS_DEV_EXT_IMAGE_FORMAT_INFO:      return sizeof(vk_ext_mem_create_node_t);
    case VK_STYPE_EXT_IMAGE_FORMAT_PROPS:              return sizeof(vk_ext_img_fmt_props_t);
    case VK_STYPE_SWAPCHAIN_IMAGE_CREATE_INFO_OHOS:    return 24U;
    case VK_STYPE_PHYS_DEV_PRESENTATION_PROPS_OHOS:    return 24U;
    case VK_STYPE_EXPORT_SEMAPHORE_CREATE_INFO:        return 24U;
    case VK_STYPE_IMPORT_MEMORY_FD_INFO_KHR:           return 24U;
    case VK_STYPE_MEMORY_DEDICATED_ALLOCATE_INFO:      return 32U;
    case VK_STYPE_IMAGE_FORMAT_LIST_CREATE_INFO:       return 32U;
    case VK_STYPE_SAMPLER_YCBCR_CONVERSION_INFO:       return 24U;
    case VK_STYPE_IMAGE_DRM_MODIFIER_LIST_CREATE_INFO_EXT: return 32U;
    case VK_STYPE_IMAGE_DRM_MODIFIER_EXPLICIT_CREATE_INFO: return 32U;
    case VK_STYPE_IMAGE_STENCIL_USAGE_CREATE_INFO:     return 24U;
    case VK_STYPE_DEBUG_UTILS_MESSENGER_CREATE_INFO_EXT: return sizeof(vk_debug_utils_messenger_ci_t);
    case VK_STYPE_DEBUG_REPORT_CALLBACK_CREATE_INFO_EXT: return sizeof(vk_debug_report_cb_ci_t);
    case VK_STYPE_DEVICE_DEVICE_MEMORY_REPORT_CREATE_INFO_EXT: return sizeof(vk_device_memory_report_ci_t);
    default:                                           return 0U;
    }
}

/* Clones an unknown const struct up to PNEXT_SLOT_CAP bytes without ever
 * faulting across a PROT_NONE / unmapped page boundary or mutating src. */
static size_t safe_clone_unknown_const_node(uint8_t *dst, size_t cap, const void *src) {
    long ps = sysconf(_SC_PAGESIZE);
    size_t page_sz = (ps > 0) ? (size_t)ps : 4096U;
    uintptr_t addr = (uintptr_t)src;
    size_t rem_in_page = page_sz - (addr & (page_sz - 1U));
    size_t first = (rem_in_page < cap) ? rem_in_page : cap;
    memcpy(dst, src, first);
    if (first >= cap) {
        return cap;
    }
    /* Cold boundary case: unknown struct straddles page end; probe remaining bytes
     * through kernel copy_from_user (pipe write) which returns EFAULT instead of SIGSEGV
     * if the next page is unmapped or PROT_NONE. */
    int pfd[2] = { -1, -1 };
    size_t total = first;
    if (pipe2(pfd, O_CLOEXEC | O_NONBLOCK) == 0) {
        size_t rem = cap - first;
        ssize_t wn = write(pfd[1], (const uint8_t *)src + first, rem);
        if (wn > 0) {
            ssize_t rn = read(pfd[0], dst + first, (size_t)wn);
            if (rn > 0) {
                total += (size_t)rn;
            }
        }
        close(pfd[0]);
        close(pfd[1]);
    }
    return total;
}

static void patch_ctx_sync_out_and_cleanup(pnext_patch_ctx_t *ctx) {
    for (size_t i = 0; i < ctx->node_cnt; ++i) {
        int32_t st = ctx->orig_stype[i];
        if (ctx->writable_orig_out[i] && ctx->node_sz[i] > 16U) {
            if (st == VK_STYPE_NATIVE_BUFFER_USAGE_OHOS) {
                uint64_t and_u = 0ULL;
                memcpy(&and_u, ctx->nodes[i] + 16U, sizeof(uint64_t));
                uint64_t oh_u = VK_HYB_USAGE_AND_TO_OH(and_u);
                memcpy((uint8_t *)ctx->writable_orig_out[i] + 16U, &oh_u, sizeof(uint64_t));
            } else if (st == VK_STYPE_PHYS_DEV_PRESENTATION_PROPS_OHOS) {
                /* R4P8-G2 (#1 weather): Force sharedImage (VkBool32 @ +0x10) to VK_FALSE (0U)
                 * without modifying sType/pNext (+0x00..+0x0F), tail padding (+0x14..+0x17),
                 * or sibling nodes in the pNext chain; eliminates OHOS VulkanSwapchainLayer
                 * "NativeWindow Not Support Shared Mode" (6x). */
                if (ctx->node_sz[i] >= 20U) {
                    uint32_t shared_image = 0U;
                    memcpy((uint8_t *)ctx->writable_orig_out[i] + 16U, &shared_image, sizeof(uint32_t));
                }
            } else if (st == VK_STYPE_NATIVE_BUFFER_PROPERTIES_OHOS ||
                       st == VK_STYPE_NATIVE_BUFFER_FORMAT_PROPS_OHOS ||
                       st == VK_STYPE_EXT_IMAGE_FORMAT_PROPS) {
                memcpy((uint8_t *)ctx->writable_orig_out[i] + 16U,
                       ctx->nodes[i] + 16U,
                       ctx->node_sz[i] - 16U);
            }
        }
    }
    for (size_t i = 0; i < ctx->ahb_cnt; ++i) {
        if (ctx->ahbs[i]) {
            void (*ahb_rel)(bionic_AHardwareBuffer_t *) =
                (void (*)(bionic_AHardwareBuffer_t *))VK_HYB_WSI_LOOKUP("AHardwareBuffer_release");
            if (ahb_rel) ahb_rel(ctx->ahbs[i]);
            ctx->ahbs[i] = NULL;
        }
    }
}

static const void *translate_pnext_ohos_to_android(const void *pnext, pnext_patch_ctx_t *ctx) {
    if (!pnext || !ctx) return pnext;

    /* Pass 1: Read-only scan (bounded to 64 nodes against cyclic chains) to find the last
     * node requiring translation. If a callback/OHOS node lies beyond MAX_PATCH_PNEXT,
     * Fail-Closed instead of silently forwarding unwrapped host callbacks to Mali. */
    const vk_const_hdr_t *scan = (const vk_const_hdr_t *)pnext;
    int last_trans_idx = -1;
    int scan_idx = 0;
    while (scan && scan_idx < 64) {
        if (pnext_node_needs_translation(scan)) {
            last_trans_idx = scan_idx;
        }
        scan = (const vk_const_hdr_t *)scan->pNext;
        scan_idx++;
    }
    if (last_trans_idx >= (int)MAX_PATCH_PNEXT) {
        ctx->translate_failed = 1;
        VK_HYB_TRACE("VK_PNEXT", -1, "Fail-Closed: pNext translation node at idx=%d exceeds cap=%u",
                     last_trans_idx, MAX_PATCH_PNEXT);
        return pnext;
    }
    /* Fast path: zero OHOS/callback nodes in chain -> zero allocation, zero mutation, exact passthrough */
    if (last_trans_idx < 0) {
        return pnext;
    }

    const vk_const_hdr_t *cur = (const vk_const_hdr_t *)pnext;
    vk_struct_hdr_t *head = NULL;
    vk_struct_hdr_t *prev = NULL;

    for (int step = 0; cur && step <= last_trans_idx && ctx->node_cnt < MAX_PATCH_PNEXT; ++step) {
        size_t idx = ctx->node_cnt++;
        uint8_t *slot = ctx->nodes[idx];
        memset(slot, 0, PNEXT_SLOT_CAP);

        size_t sz = known_vk_struct_size(cur->sType);
        if (sz > 0U) {
            if (sz > PNEXT_SLOT_CAP) sz = PNEXT_SLOT_CAP;
            memcpy(slot, cur, sz);
        } else {
            sz = safe_clone_unknown_const_node(slot, PNEXT_SLOT_CAP, cur);
        }

        ctx->orig_stype[idx] = cur->sType;
        ctx->node_sz[idx] = sz;
        /* Only Vulkan output query structs are ever written back after driver call */
        if (cur->sType == VK_STYPE_NATIVE_BUFFER_USAGE_OHOS ||
            cur->sType == VK_STYPE_NATIVE_BUFFER_PROPERTIES_OHOS ||
            cur->sType == VK_STYPE_NATIVE_BUFFER_FORMAT_PROPS_OHOS ||
            cur->sType == VK_STYPE_PHYS_DEV_PRESENTATION_PROPS_OHOS ||
            cur->sType == VK_STYPE_EXT_IMAGE_FORMAT_PROPS) {
            ctx->writable_orig_out[idx] = (void *)(uintptr_t)cur;
        } else {
            ctx->writable_orig_out[idx] = NULL;
        }

        vk_struct_hdr_t *dst = (vk_struct_hdr_t *)slot;
        if (cur->sType == VK_STYPE_NATIVE_BUFFER_OHOS) {
            const vk_native_buffer_ohos_in_t *in_nb = (const vk_native_buffer_ohos_in_t *)cur;
            vk_native_buffer_android_t *nb = (vk_native_buffer_android_t *)slot;
            memset(nb, 0, sizeof(*nb));
            nb->sType = VK_STYPE_NATIVE_BUFFER_ANDROID;
            ctx->node_sz[idx] = sizeof(*nb);
            bionic_AHardwareBuffer_t *ahb = NULL;
            bionic_native_handle_t *nh = VK_HYB_NH_FROM_OH(in_nb->handle, &ahb);
            if (nh && ahb) {
                nb->handle = nh;
                nb->ahb = ahb;
                dijun_shim_buffer_meta_t meta;
                if (VK_HYB_QUERY_HANDLE_META(nh, &meta) == 0) {
                    nb->stride = (int32_t)(meta.stride_px ? meta.stride_px : meta.width);
                    nb->format = (int32_t)meta.android_format;
                    nb->usage = (int32_t)(meta.usage & 0xffffffffULL);
                    nb->consumer = meta.usage;
                    nb->producer = meta.usage;
                    nb->usage3 = meta.usage;
                }
            } else {
                nb->handle = NULL;
                nb->ahb = NULL;
                ctx->translate_failed = 1;
                VK_HYB_TRACE("VK_NB_BAD", -3, "rejecting unwrappable VkNativeBufferOHOS handle=%p", in_nb->handle);
            }
            if (ahb && ctx->ahb_cnt < MAX_PATCH_PNEXT) {
                size_t ahb_slot = ctx->ahb_cnt++;
                ctx->ahbs[ahb_slot] = ahb;
                if (!ctx->has_native_buf_ahb) {
                    ctx->native_buf_ahb = ahb;
                    ctx->native_buf_ahb_idx = ahb_slot;
                    ctx->has_native_buf_ahb = 1;
                }
            }
        } else if (cur->sType == VK_STYPE_SWAPCHAIN_IMAGE_CREATE_INFO_OHOS) {
            dst->sType = VK_STYPE_SWAPCHAIN_IMAGE_CREATE_INFO_ANDROID;
        } else if (cur->sType == VK_STYPE_PHYS_DEV_PRESENTATION_PROPS_OHOS) {
            dst->sType = VK_STYPE_PHYS_DEV_PRESENTATION_PROPS_ANDROID;
        } else if (cur->sType == VK_STYPE_NATIVE_BUFFER_USAGE_OHOS) {
            dst->sType = VK_STYPE_AHB_USAGE_ANDROID;
        } else if (cur->sType == VK_STYPE_NATIVE_BUFFER_PROPERTIES_OHOS) {
            dst->sType = VK_STYPE_AHB_PROPERTIES_ANDROID;
        } else if (cur->sType == VK_STYPE_NATIVE_BUFFER_FORMAT_PROPS_OHOS) {
            dst->sType = VK_STYPE_AHB_FORMAT_PROPS_ANDROID;
        } else if (cur->sType == VK_STYPE_IMPORT_NATIVE_BUFFER_INFO_OHOS) {
            vk_import_nb_node_t *im = (vk_import_nb_node_t *)slot;
            im->sType = VK_STYPE_IMPORT_AHB_INFO_ANDROID;
            bionic_AHardwareBuffer_t *ahb = VK_HYB_WRAP_NB(im->buffer, NULL);
            if (ahb) {
                im->buffer = ahb;
                if (ctx->ahb_cnt < MAX_PATCH_PNEXT) ctx->ahbs[ctx->ahb_cnt++] = ahb;
            } else {
                im->buffer = NULL;
                ctx->translate_failed = 1;
                VK_HYB_TRACE("VK_NB_BAD", -3, "rejecting unwrappable VkImportNativeBufferInfoOHOS buffer");
            }
        } else if (cur->sType == VK_STYPE_MEMORY_GET_NATIVE_BUFFER_INFO_OHOS) {
            dst->sType = VK_STYPE_MEMORY_GET_AHB_INFO_ANDROID;
        } else if (cur->sType == VK_STYPE_EXTERNAL_FORMAT_OHOS) {
            dst->sType = VK_STYPE_EXTERNAL_FORMAT_ANDROID;
        } else if (cur->sType == VK_STYPE_EXTERNAL_MEMORY_IMAGE_CREATE_INFO ||
                   cur->sType == VK_STYPE_EXTERNAL_MEMORY_ALLOCATE_INFO ||
                   cur->sType == VK_STYPE_PHYS_DEV_EXT_IMAGE_FORMAT_INFO) {
            vk_ext_mem_create_node_t *em = (vk_ext_mem_create_node_t *)slot;
            if (em->handleTypes & (VK_EXT_MEM_HANDLE_OHOS_NB | VK_EXT_MEM_HANDLE_OH_NB)) {
                em->handleTypes &= ~(VK_EXT_MEM_HANDLE_OHOS_NB | VK_EXT_MEM_HANDLE_OH_NB);
                em->handleTypes |= VK_EXT_MEM_HANDLE_ANDROID_AHB;
            }
        } else if (cur->sType == VK_STYPE_DEBUG_UTILS_MESSENGER_CREATE_INFO_EXT) {
            vk_debug_utils_messenger_ci_t *du = (vk_debug_utils_messenger_ci_t *)slot;
            if (du->pfnUserCallback) {
                void *w = vk_wrap_host_callback(du->pfnUserCallback);
                if (!w) {
                    du->pfnUserCallback = NULL;
                    ctx->translate_failed = 1;
                    VK_HYB_TRACE("VK_DBG", -1, "Fail-Closed: pNext DebugUtilsMessenger wrap returned NULL");
                } else {
                    du->pfnUserCallback = w;
                }
            }
        } else if (cur->sType == VK_STYPE_DEBUG_REPORT_CALLBACK_CREATE_INFO_EXT) {
            vk_debug_report_cb_ci_t *dr = (vk_debug_report_cb_ci_t *)slot;
            if (dr->pfnCallback) {
                void *w = vk_wrap_host_callback(dr->pfnCallback);
                if (!w) {
                    dr->pfnCallback = NULL;
                    ctx->translate_failed = 1;
                    VK_HYB_TRACE("VK_DBG", -1, "Fail-Closed: pNext DebugReportCallback wrap returned NULL");
                } else {
                    dr->pfnCallback = w;
                }
            }
        } else if (cur->sType == VK_STYPE_DEVICE_DEVICE_MEMORY_REPORT_CREATE_INFO_EXT) {
            vk_device_memory_report_ci_t *dm = (vk_device_memory_report_ci_t *)slot;
            if (dm->pfnUserCallback) {
                void *w = vk_wrap_host_callback(dm->pfnUserCallback);
                if (!w) {
                    dm->pfnUserCallback = NULL;
                    ctx->translate_failed = 1;
                    VK_HYB_TRACE("VK_DBG", -1, "Fail-Closed: pNext DeviceMemoryReport wrap returned NULL");
                } else {
                    dm->pfnUserCallback = w;
                }
            }
        }

        if (!head) head = dst;
        if (prev) prev->pNext = dst;
        prev = dst;
        cur = (const vk_const_hdr_t *)cur->pNext;
    }

    /* Link directly to untouched tail (any remaining const/unknown nodes stay intact in-place) */
    if (prev) prev->pNext = (void *)(uintptr_t)cur;
    return head ? (const void *)head : pnext;
}

static VkResult wrapped_CreateInstance(const vk_inst_create_info_t *ci, const void *alloc, void **inst) {
    if (!g_mali_create_inst || !ci) return VK_ERROR_INITIALIZATION_FAILED;
    /* Defense-in-depth Fail-Closed guard: never enter libGLES_mali.so::vkCreateInstance
     * when /dev/mali0..9 is unavailable (prevents 0xf38a5c NULL-deref SIGSEGV). */
    char derr[160] = {0};
    if (vk_mali_devnode_preflight(derr, sizeof(derr)) != 0) {
        VK_HYB_TRACE("VK_CREATE_INST", VK_ERROR_INITIALIZATION_FAILED,
                     "Fail-Closed: %s", derr[0] ? derr : "mali_devnode_unavailable");
        if (!g_vk_test_mock_mode && g_vk_use_mali) {
            VK_HYB_ROUTER_END_MALI(&g_vk_dec, 0, derr[0] ? derr : "mali_devnode_unavailable");
        }
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    vk_alloc_callbacks_t local_alloc;
    const void *safe_alloc = NULL;
    if (vk_wrap_allocator_callbacks(alloc, &local_alloc, &safe_alloc) != 0) {
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    }
    pnext_patch_ctx_t pctx;
    memset(&pctx, 0, sizeof(pctx));
    vk_inst_create_info_t mod = *ci;
    if (ci->pNext) {
        mod.pNext = translate_pnext_ohos_to_android(ci->pNext, &pctx);
        if (pctx.translate_failed) {
            patch_ctx_sync_out_and_cleanup(&pctx);
            return VK_ERROR_OUT_OF_HOST_MEMORY;
        }
    }
    const char *exts[128];
    uint32_t out_n = 0;
    for (uint32_t i = 0; i < ci->enabledExtensionCount && out_n < 128U; ++i) {
        const char *en = ci->ppEnabledExtensionNames[i];
        if (en && strcmp(en, "VK_OHOS_surface") == 0) {
            continue;
        }
        exts[out_n++] = en;
    }
    mod.enabledExtensionCount = out_n;
    mod.ppEnabledExtensionNames = exts;
    VkResult rc = g_mali_create_inst(&mod, safe_alloc, inst);
    patch_ctx_sync_out_and_cleanup(&pctx);
    if (rc == VK_SUCCESS && !g_vk_test_mock_mode && g_vk_use_mali) {
        VK_HYB_ROUTER_END_MALI(&g_vk_dec, 1, NULL);
    } else if (!g_vk_test_mock_mode && g_vk_use_mali &&
               (rc == VK_ERROR_INITIALIZATION_FAILED || rc == VK_ERROR_DEVICE_LOST)) {
        VK_HYB_ROUTER_END_MALI(&g_vk_dec, 0, "mali_vkCreateInstance_failed");
    }
    return rc;
}

static VkResult wrapped_EnumerateDeviceExtensionProperties(VkPhysicalDevice pd, const char *layer,
                                                          uint32_t *count, vk_ext_prop_t *props) {
    VkResult (*fn)(VkPhysicalDevice, const char *, uint32_t *, vk_ext_prop_t *) =
        __atomic_load_n(&g_raw_EnumDevExt, __ATOMIC_ACQUIRE);
    if (!fn) return VK_ERROR_INITIALIZATION_FAILED;
    VkResult rc = fn(pd, layer, count, props);
    if (props && count) {
        for (uint32_t i = 0; i < *count; ++i) {
            if (strcmp(props[i].extensionName, "VK_ANDROID_native_buffer") == 0) {
                snprintf(props[i].extensionName, sizeof(props[i].extensionName), "VK_OHOS_native_buffer");
            } else if (strcmp(props[i].extensionName, "VK_ANDROID_external_memory_android_hardware_buffer") == 0) {
                snprintf(props[i].extensionName, sizeof(props[i].extensionName), "VK_OHOS_external_memory");
            }
        }
    }
    return rc;
}

static PFN_vkVoidFunction wrapped_GetDeviceProcAddr(VkDevice dev, const char *pName);

static void populate_dev_dispatch_slot(VkDevice dev, PFN_vkVoidFunction (*gdpa)(VkDevice, const char *)) {
    if (!dev || !gdpa) return;
    vk_dev_dispatch_t d;
    memset(&d, 0, sizeof(d));
    d.dev = dev;
    d.used = 1;
    d.GetDeviceProcAddr = gdpa;

#define RESOLVE_DEV(field, sym, fntype) \
    d.field = (fntype)wrap_vk_fn_if_needed((void *)gdpa(dev, sym))

    RESOLVE_DEV(DestroyDevice, "vkDestroyDevice", void (*)(VkDevice, const void *));
    RESOLVE_DEV(GetDeviceQueue, "vkGetDeviceQueue", void (*)(VkDevice, uint32_t, uint32_t, VkQueue *));
    RESOLVE_DEV(GetDeviceQueue2, "vkGetDeviceQueue2", void (*)(VkDevice, const void *, VkQueue *));
    RESOLVE_DEV(CreateImage, "vkCreateImage", VkResult (*)(VkDevice, const void *, const void *, VkImage *));
    RESOLVE_DEV(DestroyImage, "vkDestroyImage", void (*)(VkDevice, VkImage, const void *));
    RESOLVE_DEV(AllocateMemory, "vkAllocateMemory", VkResult (*)(VkDevice, const void *, const void *, VkDeviceMemory *));
    RESOLVE_DEV(FreeMemory, "vkFreeMemory", void (*)(VkDevice, VkDeviceMemory, const void *));
    RESOLVE_DEV(CreateSamplerYcbcrConversion, "vkCreateSamplerYcbcrConversion",
                VkResult (*)(VkDevice, const void *, const void *, uint64_t *));
    RESOLVE_DEV(CreateSamplerYcbcrConversionKHR, "vkCreateSamplerYcbcrConversionKHR",
                VkResult (*)(VkDevice, const void *, const void *, uint64_t *));
    RESOLVE_DEV(DestroySamplerYcbcrConversion, "vkDestroySamplerYcbcrConversion",
                void (*)(VkDevice, uint64_t, const void *));
    RESOLVE_DEV(DestroySamplerYcbcrConversionKHR, "vkDestroySamplerYcbcrConversionKHR",
                void (*)(VkDevice, uint64_t, const void *));
    RESOLVE_DEV(CreateSemaphore, "vkCreateSemaphore", VkResult (*)(VkDevice, const void *, const void *, VkSemaphore *));
    RESOLVE_DEV(DestroySemaphore, "vkDestroySemaphore", void (*)(VkDevice, VkSemaphore, const void *));
    RESOLVE_DEV(QueueSubmit, "vkQueueSubmit", VkResult (*)(VkQueue, uint32_t, const vk_submit_info_t *, uint64_t));
    RESOLVE_DEV(QueueSubmit2, "vkQueueSubmit2", VkResult (*)(VkQueue, uint32_t, const vk_submit_info2_t *, uint64_t));
    RESOLVE_DEV(QueueSubmit2KHR, "vkQueueSubmit2KHR", VkResult (*)(VkQueue, uint32_t, const vk_submit_info2_t *, uint64_t));
    RESOLVE_DEV(GetSemaphoreFdKHR, "vkGetSemaphoreFdKHR", VkResult (*)(VkDevice, const vk_sem_get_fd_info_t *, int *));
    RESOLVE_DEV(ImportSemaphoreFdKHR, "vkImportSemaphoreFdKHR", VkResult (*)(VkDevice, const vk_import_sem_fd_info_t *));
    RESOLVE_DEV(ImportFenceFdKHR, "vkImportFenceFdKHR", VkResult (*)(VkDevice, const vk_import_fence_fd_info_t *));
    RESOLVE_DEV(GetSwapchainUsage2ANDROID, "vkGetSwapchainGrallocUsage2ANDROID",
                VkResult (*)(VkDevice, int32_t, VkFlags, VkFlags, uint64_t *, uint64_t *));
    RESOLVE_DEV(GetSwapchainUsageANDROID, "vkGetSwapchainGrallocUsageANDROID",
                VkResult (*)(VkDevice, int32_t, VkFlags, int *));
    RESOLVE_DEV(AcquireImageANDROID, "vkAcquireImageANDROID",
                VkResult (*)(VkDevice, VkImage, int, VkSemaphore, uint64_t));
    RESOLVE_DEV(QueueSignalReleaseImageANDROID, "vkQueueSignalReleaseImageANDROID",
                VkResult (*)(VkQueue, uint32_t, const VkSemaphore *, VkImage, int *));
    RESOLVE_DEV(GetAHBPropsANDROID, "vkGetAndroidHardwareBufferPropertiesANDROID",
                VkResult (*)(VkDevice, const void *, void *));
    RESOLVE_DEV(GetMemAHBANDROID, "vkGetMemoryAndroidHardwareBufferANDROID",
                VkResult (*)(VkDevice, const vk_mem_get_nb_node_t *, void **));
#undef RESOLVE_DEV

    pthread_rwlock_wrlock(&g_dev_rwlock);
    int free_idx = -1;
    for (size_t i = 0; i < MAX_VK_DEVS; ++i) {
        if (g_devs[i].used && g_devs[i].dev == dev) {
            g_devs[i] = d;
            pthread_rwlock_unlock(&g_dev_rwlock);
            return;
        }
        if (!g_devs[i].used && free_idx < 0) {
            free_idx = (int)i;
        }
    }
    if (free_idx >= 0) {
        g_devs[free_idx] = d;
    } else {
        g_devs[MAX_VK_DEVS - 1U] = d;
        VK_HYB_TRACE("VK_DEV_OVF", (int32_t)MAX_VK_DEVS,
                     "VkDevice dispatch table full (%u slots), overwriting last slot", MAX_VK_DEVS);
    }
    pthread_rwlock_unlock(&g_dev_rwlock);
}

static VkResult wrapped_CreateDevice(VkPhysicalDevice pd, const vk_device_create_info_t *ci,
                                     const void *alloc, VkDevice *out_dev) {
    VkResult (*fn_cd)(VkPhysicalDevice, const vk_device_create_info_t *, const void *, VkDevice *) =
        __atomic_load_n(&g_raw_CreateDevice, __ATOMIC_ACQUIRE);
    PFN_vkVoidFunction (*fn_gdpa)(VkDevice, const char *) =
        __atomic_load_n(&g_raw_GetDeviceProcAddr, __ATOMIC_ACQUIRE);
    if (!fn_cd || !ci || !out_dev) return VK_ERROR_INITIALIZATION_FAILED;
    vk_alloc_callbacks_t local_alloc;
    const void *safe_alloc = NULL;
    if (vk_wrap_allocator_callbacks(alloc, &local_alloc, &safe_alloc) != 0) {
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    }
    pnext_patch_ctx_t pctx;
    memset(&pctx, 0, sizeof(pctx));
    vk_device_create_info_t mod = *ci;
    if (ci->pNext) {
        mod.pNext = translate_pnext_ohos_to_android(ci->pNext, &pctx);
        if (pctx.translate_failed) {
            patch_ctx_sync_out_and_cleanup(&pctx);
            return VK_ERROR_OUT_OF_HOST_MEMORY;
        }
    }
    const char *exts[128];
    uint32_t n = ci->enabledExtensionCount < 128 ? ci->enabledExtensionCount : 128;
    for (uint32_t i = 0; i < n; ++i) {
        const char *en = ci->ppEnabledExtensionNames[i];
        if (en && strcmp(en, "VK_OHOS_native_buffer") == 0) {
            exts[i] = "VK_ANDROID_native_buffer";
        } else if (en && strcmp(en, "VK_OHOS_external_memory") == 0) {
            exts[i] = "VK_ANDROID_external_memory_android_hardware_buffer";
        } else {
            exts[i] = en;
        }
    }
    mod.enabledExtensionCount = n;
    mod.ppEnabledExtensionNames = exts;
    VkResult rc = fn_cd(pd, &mod, safe_alloc, out_dev);
    patch_ctx_sync_out_and_cleanup(&pctx);
    if (rc == VK_SUCCESS && *out_dev && fn_gdpa) {
        populate_dev_dispatch_slot(*out_dev, fn_gdpa);
        if (!g_vk_test_mock_mode && g_vk_use_mali) {
            VK_HYB_ROUTER_END_MALI(&g_vk_dec, 1, NULL);
        }
    } else if (!g_vk_test_mock_mode && g_vk_use_mali &&
               (rc == VK_ERROR_INITIALIZATION_FAILED || rc == VK_ERROR_DEVICE_LOST)) {
        VK_HYB_ROUTER_END_MALI(&g_vk_dec, 0, "mali_vkCreateDevice_failed");
    }
    return rc;
}

static void wrapped_DestroyDevice(VkDevice dev, const void *alloc) {
    if (!dev) return;
    void (*raw_destroy)(VkDevice, const void *) = NULL;
    pthread_rwlock_wrlock(&g_dev_rwlock);
    for (size_t i = 0; i < MAX_VK_QUEUES; ++i) {
        if (g_queues[i].used && g_queues[i].dev == dev) {
            memset(&g_queues[i], 0, sizeof(g_queues[i]));
        }
    }
    for (size_t i = 0; i < MAX_VK_DEVS; ++i) {
        if (g_devs[i].used && g_devs[i].dev == dev) {
            raw_destroy = g_devs[i].DestroyDevice;
            memset(&g_devs[i], 0, sizeof(g_devs[i]));
            break;
        }
    }
    pthread_rwlock_unlock(&g_dev_rwlock);
    bionic_AHardwareBuffer_t *stack_detached[64];
    bionic_AHardwareBuffer_t **heap_detached = NULL;
    size_t detached_cnt = vk_img_ahb_detach_for_device(
        dev, stack_detached, 64U, &heap_detached);
    bionic_AHardwareBuffer_t **detached_arr = heap_detached ? heap_detached : stack_detached;
    if (raw_destroy) {
        vk_alloc_callbacks_t local_alloc;
        const void *safe_alloc = NULL;
        if (vk_wrap_allocator_callbacks(alloc, &local_alloc, &safe_alloc) != 0) {
            safe_alloc = NULL;
        }
        raw_destroy(dev, safe_alloc);
    }
    for (size_t i = 0; i < detached_cnt; ++i) {
        vk_img_ahb_drop_ref(detached_arr[i]);
    }
    if (heap_detached) free(heap_detached);
    vk_img_ahb_release_for_device(dev);
}

static void wrapped_GetDeviceQueue(VkDevice dev, uint32_t qfi, uint32_t qi, VkQueue *pQueue) {
    vk_dev_dispatch_t d;
    if (!pQueue || !lookup_dev_dispatch(dev, &d) || !d.GetDeviceQueue) return;
    d.GetDeviceQueue(dev, qfi, qi, pQueue);
    if (*pQueue) {
        register_queue_owner(dev, *pQueue);
    }
}

static void wrapped_GetDeviceQueue2(VkDevice dev, const void *pQueueInfo, VkQueue *pQueue) {
    vk_dev_dispatch_t d;
    if (!pQueue || !lookup_dev_dispatch(dev, &d) || !d.GetDeviceQueue2) return;
    d.GetDeviceQueue2(dev, pQueueInfo, pQueue);
    if (*pQueue) {
        register_queue_owner(dev, *pQueue);
    }
}

static int32_t vk_fmt_to_ohos_fmt_hint(int32_t vk_fmt) {
    switch (vk_fmt) {
    case 4:                                 return DIJUN_OHOS_FMT_RGB_565;
    case 9: case 15:                        return DIJUN_OHOS_FMT_ALPHA_8;      /* VK_FORMAT_R8_UNORM / SRGB */
    case 23: case 29: case 30: case 36:     return DIJUN_OHOS_FMT_RGB_888;      /* VK_FORMAT_R8G8B8 / B8G8R8 */
    case 37: case 43:                       return DIJUN_OHOS_FMT_RGBA_8888;
    case 44: case 50:                       return DIJUN_OHOS_FMT_BGRA_8888;
    case 64:                                return DIJUN_OHOS_FMT_RGBA_1010102;
    case 97:                                return DIJUN_OHOS_FMT_RGBA16_FLOAT;
    case 1000156000:                        return DIJUN_OHOS_FMT_YCBCR_420_P;  /* G8_B8_R8_3PLANE_420 */
    case 1000156003:                        return DIJUN_OHOS_FMT_YCBCR_420_SP; /* G8_B8R8_2PLANE_420 */
    case 1000156006:                        return DIJUN_OHOS_FMT_YCBCR_P010;   /* G10X6_B10X6R10X6_2PLANE_420 */
    default:                                return DIJUN_OHOS_FMT_RGBA_8888;
    }
}

static VkResult wrapped_CreateImage(VkDevice dev, const vk_image_create_info_t *ci,
                                    const void *alloc, VkImage *img) {
    vk_dev_dispatch_t d;
    if (!ci || !lookup_dev_dispatch(dev, &d) || !d.CreateImage) return VK_ERROR_INITIALIZATION_FAILED;
    vk_alloc_callbacks_t local_alloc;
    const void *safe_alloc = NULL;
    if (vk_wrap_allocator_callbacks(alloc, &local_alloc, &safe_alloc) != 0) {
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    }
    if (!ci->pNext) return d.CreateImage(dev, ci, safe_alloc, img);

    pnext_patch_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    const void *new_pnext = translate_pnext_ohos_to_android(ci->pNext, &ctx);
    if (ctx.translate_failed) {
        patch_ctx_sync_out_and_cleanup(&ctx);
        return VK_ERROR_INITIALIZATION_FAILED;
    }

    /* Sanitize VK_IMAGE_TILING_DRM_FORMAT_MODIFIER_EXT (tiling == 1000158000) modifier list
     * against DPU D1+ whitelist without mutating caller const nodes. */
    uint64_t safe_mods[64];
    vk_img_drm_mod_list_t mod_list_clone;
    vk_struct_hdr_t prefix_clones[MAX_PATCH_PNEXT];
    uint8_t prefix_storage[MAX_PATCH_PNEXT][PNEXT_SLOT_CAP];
    const void *final_pnext = new_pnext;

    if (ci->tiling == 1000158000) {
        const vk_const_hdr_t *scan = (const vk_const_hdr_t *)new_pnext;
        int mod_idx = -1, idx = 0;
        const vk_img_drm_mod_list_t *orig_ml = NULL;
        int32_t oh_fmt = vk_fmt_to_ohos_fmt_hint(ci->format);
        while (scan && idx < (int)MAX_PATCH_PNEXT) {
            if (scan->sType == VK_STYPE_IMAGE_DRM_MODIFIER_LIST_CREATE_INFO_EXT) {
                orig_ml = (const vk_img_drm_mod_list_t *)scan;
                mod_idx = idx;
                break;
            }
            scan = (const vk_const_hdr_t *)scan->pNext;
            idx++;
        }
        if (orig_ml && orig_ml->pDrmFormatModifiers && orig_ml->drmFormatModifierCount > 0U) {
            int any_rejected = 0;
            uint32_t out_cnt = 0U;
            uint32_t lim = orig_ml->drmFormatModifierCount < 64U ? orig_ml->drmFormatModifierCount : 64U;
            for (uint32_t k = 0; k < lim; ++k) {
                uint64_t m = orig_ml->pDrmFormatModifiers[k];
                if (VK_HYB_DPU_MOD_OK(oh_fmt, m)) {
                    safe_mods[out_cnt++] = m;
                } else {
                    any_rejected = 1;
                    VK_HYB_TRACE("VK_MOD_REJECT", oh_fmt,
                                 "stripped non-DPU-D1+ VkImage modifier=0x%llx",
                                 (unsigned long long)m);
                }
            }
            if (any_rejected) {
                if (out_cnt == 0U) {
                    safe_mods[out_cnt++] = DIJUN_DRM_FORMAT_MOD_LINEAR;
                }
                mod_list_clone = *orig_ml;
                mod_list_clone.drmFormatModifierCount = out_cnt;
                mod_list_clone.pDrmFormatModifiers = safe_mods;
                (void)prefix_clones;
                if (mod_idx == 0) {
                    final_pnext = &mod_list_clone;
                } else {
                    const vk_const_hdr_t *p = (const vk_const_hdr_t *)new_pnext;
                    vk_struct_hdr_t *prev = NULL;
                    for (int s = 0; s < mod_idx && p; ++s) {
                        memset(prefix_storage[s], 0, PNEXT_SLOT_CAP);
                        size_t ksz = known_vk_struct_size(p->sType);
                        if (ksz > 0U) memcpy(prefix_storage[s], p, ksz);
                        else safe_clone_unknown_const_node(prefix_storage[s], PNEXT_SLOT_CAP, p);
                        vk_struct_hdr_t *cur_c = (vk_struct_hdr_t *)prefix_storage[s];
                        if (prev) prev->pNext = cur_c;
                        prev = cur_c;
                        p = (const vk_const_hdr_t *)p->pNext;
                    }
                    if (prev) prev->pNext = &mod_list_clone;
                    final_pnext = prefix_storage[0];
                }
            }
        }
    }

    if (final_pnext == ci->pNext && ctx.node_cnt == 0) {
        return d.CreateImage(dev, ci, safe_alloc, img);
    }
    vk_image_create_info_t local_ci = *ci;
    local_ci.pNext = final_pnext;
    VkResult rc = d.CreateImage(dev, &local_ci, safe_alloc, img);
    if (rc == VK_SUCCESS && img && *img != 0 &&
        ctx.has_native_buf_ahb && ctx.native_buf_ahb &&
        ctx.native_buf_ahb_idx < ctx.ahb_cnt &&
        ctx.ahbs[ctx.native_buf_ahb_idx] == ctx.native_buf_ahb) {
        if (vk_img_ahb_retain(dev, *img, ctx.native_buf_ahb) == 0) {
            ctx.ahbs[ctx.native_buf_ahb_idx] = NULL;
        }
    }
    patch_ctx_sync_out_and_cleanup(&ctx);
    return rc;
}

static void wrapped_DestroyImage(VkDevice dev, VkImage img, const void *alloc) {
    /* Detach BEFORE d.DestroyImage to eliminate ABA handle-reuse races: if a
     * concurrent thread receives the recycled VkImage handle from vkCreateImage
     * right after d.DestroyImage frees it, T1 owns its local ahb pointer (with
     * dmabuf_fd kept open during d.DestroyImage for Mali 0xb4e75c crc_cache
     * eviction) and drops ONLY H1's AHB after d.DestroyImage returns. */
    bionic_AHardwareBuffer_t *ahb = vk_img_ahb_detach_for_image(dev, img);
    vk_dev_dispatch_t d;
    if (lookup_dev_dispatch(dev, &d) && d.DestroyImage) {
        vk_alloc_callbacks_t local_alloc;
        const void *safe_alloc = NULL;
        if (vk_wrap_allocator_callbacks(alloc, &local_alloc, &safe_alloc) != 0) {
            safe_alloc = NULL;
        }
        d.DestroyImage(dev, img, safe_alloc);
    }
    if (ahb) vk_img_ahb_drop_ref(ahb);
}

static VkResult wrapped_AllocateMemory(VkDevice dev, const vk_mem_alloc_info_t *ai,
                                       const void *alloc, VkDeviceMemory *mem) {
    vk_dev_dispatch_t d;
    if (!ai || !lookup_dev_dispatch(dev, &d) || !d.AllocateMemory) return VK_ERROR_INITIALIZATION_FAILED;
    vk_alloc_callbacks_t local_alloc;
    const void *safe_alloc = NULL;
    if (vk_wrap_allocator_callbacks(alloc, &local_alloc, &safe_alloc) != 0) {
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    }
    if (!ai->pNext) return d.AllocateMemory(dev, ai, safe_alloc, mem);

    pnext_patch_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    const void *new_pnext = translate_pnext_ohos_to_android(ai->pNext, &ctx);
    if (ctx.translate_failed) {
        patch_ctx_sync_out_and_cleanup(&ctx);
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    if (new_pnext == ai->pNext && ctx.node_cnt == 0) {
        return d.AllocateMemory(dev, ai, safe_alloc, mem);
    }
    vk_mem_alloc_info_t local_ai = *ai;
    local_ai.pNext = new_pnext;
    VkResult rc = d.AllocateMemory(dev, &local_ai, safe_alloc, mem);
    patch_ctx_sync_out_and_cleanup(&ctx);
    return rc;
}

static void wrapped_FreeMemory(VkDevice dev, VkDeviceMemory mem, const void *alloc) {
    vk_dev_dispatch_t d;
    if (!lookup_dev_dispatch(dev, &d) || !d.FreeMemory) return;
    vk_alloc_callbacks_t local_alloc;
    const void *safe_alloc = NULL;
    if (vk_wrap_allocator_callbacks(alloc, &local_alloc, &safe_alloc) != 0) {
        safe_alloc = NULL;
    }
    d.FreeMemory(dev, mem, safe_alloc);
}

static VkResult ycbcr_create_common(VkDevice dev, const vk_sampler_ycbcr_ci_t *ci,
                                    const void *alloc, uint64_t *ycbcr, int prefer_khr) {
    vk_dev_dispatch_t d;
    if (!ci || !ycbcr || !lookup_dev_dispatch(dev, &d)) return VK_ERROR_INITIALIZATION_FAILED;
    VkResult (*fn)(VkDevice, const void *, const void *, uint64_t *) =
        prefer_khr ? (d.CreateSamplerYcbcrConversionKHR ? d.CreateSamplerYcbcrConversionKHR : d.CreateSamplerYcbcrConversion)
                   : (d.CreateSamplerYcbcrConversion ? d.CreateSamplerYcbcrConversion : d.CreateSamplerYcbcrConversionKHR);
    if (!fn) return VK_ERROR_EXTENSION_NOT_PRESENT;
    vk_alloc_callbacks_t local_alloc;
    const void *safe_alloc = NULL;
    if (vk_wrap_allocator_callbacks(alloc, &local_alloc, &safe_alloc) != 0) {
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    }
    if (!ci->pNext) return fn(dev, ci, safe_alloc, ycbcr);

    pnext_patch_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    const void *new_pnext = translate_pnext_ohos_to_android(ci->pNext, &ctx);
    if (ctx.translate_failed) {
        patch_ctx_sync_out_and_cleanup(&ctx);
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    if (new_pnext == ci->pNext && ctx.node_cnt == 0) {
        return fn(dev, ci, safe_alloc, ycbcr);
    }
    vk_sampler_ycbcr_ci_t local_ci = *ci;
    local_ci.pNext = new_pnext;
    VkResult rc = fn(dev, &local_ci, safe_alloc, ycbcr);
    patch_ctx_sync_out_and_cleanup(&ctx);
    return rc;
}

static VkResult wrapped_CreateSamplerYcbcrConversion(VkDevice dev, const vk_sampler_ycbcr_ci_t *ci,
                                                     const void *alloc, uint64_t *ycbcr) {
    return ycbcr_create_common(dev, ci, alloc, ycbcr, 0);
}

static VkResult wrapped_CreateSamplerYcbcrConversionKHR(VkDevice dev, const vk_sampler_ycbcr_ci_t *ci,
                                                        const void *alloc, uint64_t *ycbcr) {
    return ycbcr_create_common(dev, ci, alloc, ycbcr, 1);
}

static void ycbcr_destroy_common(VkDevice dev, uint64_t ycbcr, const void *alloc, int prefer_khr) {
    vk_dev_dispatch_t d;
    if (!lookup_dev_dispatch(dev, &d)) return;
    void (*fn)(VkDevice, uint64_t, const void *) =
        prefer_khr ? (d.DestroySamplerYcbcrConversionKHR ? d.DestroySamplerYcbcrConversionKHR : d.DestroySamplerYcbcrConversion)
                   : (d.DestroySamplerYcbcrConversion ? d.DestroySamplerYcbcrConversion : d.DestroySamplerYcbcrConversionKHR);
    if (!fn) return;
    vk_alloc_callbacks_t local_alloc;
    const void *safe_alloc = NULL;
    if (vk_wrap_allocator_callbacks(alloc, &local_alloc, &safe_alloc) != 0) {
        safe_alloc = NULL;
    }
    fn(dev, ycbcr, safe_alloc);
}

static void wrapped_DestroySamplerYcbcrConversion(VkDevice dev, uint64_t ycbcr, const void *alloc) {
    ycbcr_destroy_common(dev, ycbcr, alloc, 0);
}

static void wrapped_DestroySamplerYcbcrConversionKHR(VkDevice dev, uint64_t ycbcr, const void *alloc) {
    ycbcr_destroy_common(dev, ycbcr, alloc, 1);
}

static void physdev_props2_common(VkPhysicalDevice pd, vk_struct_hdr_t *pProps, int prefer_khr) {
    void (*fn_core)(VkPhysicalDevice, void *) = __atomic_load_n(&g_raw_GetPhysDevProps2, __ATOMIC_ACQUIRE);
    void (*fn_khr)(VkPhysicalDevice, void *) = __atomic_load_n(&g_raw_GetPhysDevProps2KHR, __ATOMIC_ACQUIRE);
    void (*raw_fn)(VkPhysicalDevice, void *) = prefer_khr ? (fn_khr ? fn_khr : fn_core) : (fn_core ? fn_core : fn_khr);
    if (!raw_fn || !pProps) return;
    if (!pProps->pNext) {
        raw_fn(pd, pProps);
        return;
    }
    pnext_patch_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    void *orig_pnext = pProps->pNext;
    const void *new_pnext = translate_pnext_ohos_to_android(orig_pnext, &ctx);
    if (ctx.translate_failed) {
        patch_ctx_sync_out_and_cleanup(&ctx);
        return;
    }
    if (new_pnext == orig_pnext && ctx.node_cnt == 0) {
        raw_fn(pd, pProps);
        return;
    }
    pProps->pNext = (void *)(uintptr_t)new_pnext;
    raw_fn(pd, pProps);
    pProps->pNext = orig_pnext;
    patch_ctx_sync_out_and_cleanup(&ctx);
}

static void wrapped_GetPhysicalDeviceProperties2(VkPhysicalDevice pd, void *pProps) {
    physdev_props2_common(pd, (vk_struct_hdr_t *)pProps, 0);
}

static void wrapped_GetPhysicalDeviceProperties2KHR(VkPhysicalDevice pd, void *pProps) {
    physdev_props2_common(pd, (vk_struct_hdr_t *)pProps, 1);
}

static VkFlags find_ohos_ext_handle_bit(const void *pnext) {
    const vk_const_hdr_t *cur = (const vk_const_hdr_t *)pnext;
    for (int step = 0; cur && step < (int)MAX_PATCH_PNEXT; ++step) {
        if (cur->sType == VK_STYPE_PHYS_DEV_EXT_IMAGE_FORMAT_INFO) {
            const vk_ext_mem_create_node_t *em = (const vk_ext_mem_create_node_t *)cur;
            if (em->handleTypes & VK_EXT_MEM_HANDLE_OH_NB) return VK_EXT_MEM_HANDLE_OH_NB;
            if (em->handleTypes & VK_EXT_MEM_HANDLE_OHOS_NB) return VK_EXT_MEM_HANDLE_OHOS_NB;
        }
        cur = (const vk_const_hdr_t *)cur->pNext;
    }
    return 0U;
}

static void remap_ext_img_fmt_props_ahb_to_ohos(void *pnext, VkFlags ohos_bit) {
    VkFlags target_bit = ohos_bit ? ohos_bit : VK_EXT_MEM_HANDLE_OHOS_NB;
    vk_struct_hdr_t *cur = (vk_struct_hdr_t *)pnext;
    for (int step = 0; cur && step < (int)MAX_PATCH_PNEXT; ++step) {
        if (cur->sType == VK_STYPE_EXT_IMAGE_FORMAT_PROPS) {
            vk_ext_img_fmt_props_t *ep = (vk_ext_img_fmt_props_t *)cur;
            if (ep->exportFromImportedHandleTypes & VK_EXT_MEM_HANDLE_ANDROID_AHB) {
                ep->exportFromImportedHandleTypes =
                    (ep->exportFromImportedHandleTypes & ~VK_EXT_MEM_HANDLE_ANDROID_AHB) | target_bit;
            }
            if (ep->compatibleHandleTypes & VK_EXT_MEM_HANDLE_ANDROID_AHB) {
                ep->compatibleHandleTypes =
                    (ep->compatibleHandleTypes & ~VK_EXT_MEM_HANDLE_ANDROID_AHB) | target_bit;
            }
        }
        cur = (vk_struct_hdr_t *)cur->pNext;
    }
}

static VkResult physdev_img_fmt_props2_common(VkPhysicalDevice pd, const vk_phys_dev_img_fmt_info2_t *pInfo,
                                              vk_struct_hdr_t *pProps, int prefer_khr) {
    VkResult (*fn_core)(VkPhysicalDevice, const void *, void *) =
        __atomic_load_n(&g_raw_GetPhysDevImgFmtProps2, __ATOMIC_ACQUIRE);
    VkResult (*fn_khr)(VkPhysicalDevice, const void *, void *) =
        __atomic_load_n(&g_raw_GetPhysDevImgFmtProps2KHR, __ATOMIC_ACQUIRE);
    VkResult (*raw_fn)(VkPhysicalDevice, const void *, void *) =
        prefer_khr ? (fn_khr ? fn_khr : fn_core) : (fn_core ? fn_core : fn_khr);
    if (!raw_fn) return VK_ERROR_EXTENSION_NOT_PRESENT;
    if (!pInfo || !pProps) return VK_ERROR_INITIALIZATION_FAILED;

    VkFlags ohos_bit = find_ohos_ext_handle_bit(pInfo->pNext);

    pnext_patch_ctx_t in_ctx;
    memset(&in_ctx, 0, sizeof(in_ctx));
    vk_phys_dev_img_fmt_info2_t local_info = *pInfo;
    if (pInfo->pNext) {
        local_info.pNext = translate_pnext_ohos_to_android(pInfo->pNext, &in_ctx);
        if (in_ctx.translate_failed) {
            patch_ctx_sync_out_and_cleanup(&in_ctx);
            return VK_ERROR_INITIALIZATION_FAILED;
        }
    }

    pnext_patch_ctx_t out_ctx;
    memset(&out_ctx, 0, sizeof(out_ctx));
    void *orig_props_pnext = pProps->pNext;
    if (orig_props_pnext) {
        const void *new_out_pnext = translate_pnext_ohos_to_android(orig_props_pnext, &out_ctx);
        if (out_ctx.translate_failed) {
            patch_ctx_sync_out_and_cleanup(&in_ctx);
            patch_ctx_sync_out_and_cleanup(&out_ctx);
            return VK_ERROR_INITIALIZATION_FAILED;
        }
        pProps->pNext = (void *)(uintptr_t)new_out_pnext;
    }

    VkResult rc = raw_fn(pd, &local_info, pProps);
    pProps->pNext = orig_props_pnext;
    patch_ctx_sync_out_and_cleanup(&in_ctx);
    patch_ctx_sync_out_and_cleanup(&out_ctx);
    if (orig_props_pnext) {
        remap_ext_img_fmt_props_ahb_to_ohos(orig_props_pnext, ohos_bit);
    }
    return rc;
}

static VkResult wrapped_GetPhysicalDeviceImageFormatProperties2(VkPhysicalDevice pd, const void *pInfo, void *pProps) {
    return physdev_img_fmt_props2_common(pd, (const vk_phys_dev_img_fmt_info2_t *)pInfo, (vk_struct_hdr_t *)pProps, 0);
}

static VkResult wrapped_GetPhysicalDeviceImageFormatProperties2KHR(VkPhysicalDevice pd, const void *pInfo, void *pProps) {
    return physdev_img_fmt_props2_common(pd, (const vk_phys_dev_img_fmt_info2_t *)pInfo, (vk_struct_hdr_t *)pProps, 1);
}

static VkResult wrapped_CreateSemaphore(VkDevice dev, const vk_const_hdr_t *ci,
                                        const void *alloc, VkSemaphore *sem) {
    vk_dev_dispatch_t d;
    if (!lookup_dev_dispatch(dev, &d) || !d.CreateSemaphore) return VK_ERROR_INITIALIZATION_FAILED;
    vk_alloc_callbacks_t local_alloc;
    const void *safe_alloc = NULL;
    if (vk_wrap_allocator_callbacks(alloc, &local_alloc, &safe_alloc) != 0) {
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    }
    VkResult rc = d.CreateSemaphore(dev, ci, safe_alloc, sem);
    if (rc == VK_SUCCESS && sem) {
        int exp = 0;
        const vk_const_hdr_t *n = ci ? (const vk_const_hdr_t *)ci->pNext : NULL;
        for (unsigned depth = 0U; n && depth < 64U; ++depth) {
            if (n->sType == VK_STYPE_EXPORT_SEMAPHORE_CREATE_INFO) {
                const vk_ext_mem_create_node_t *ex = (const vk_ext_mem_create_node_t *)n;
                if (ex->handleTypes & VK_EXT_MEM_HANDLE_SYNC_FD) exp = 1;
            }
            n = (const vk_const_hdr_t *)n->pNext;
        }
        VK_HYB_SEM_CREATE((uint64_t)*sem, exp);
    }
    return rc;
}

static void wrapped_DestroySemaphore(VkDevice dev, VkSemaphore sem, const void *alloc) {
    VK_HYB_SEM_DESTROY((uint64_t)sem);
    vk_dev_dispatch_t d;
    if (lookup_dev_dispatch(dev, &d) && d.DestroySemaphore) {
        vk_alloc_callbacks_t local_alloc;
        const void *safe_alloc = NULL;
        if (vk_wrap_allocator_callbacks(alloc, &local_alloc, &safe_alloc) != 0) {
            safe_alloc = NULL;
        }
        d.DestroySemaphore(dev, sem, safe_alloc);
    }
}

static VkResult wrapped_QueueSubmit(VkQueue q, uint32_t cnt, const vk_submit_info_t *subs, uint64_t fence) {
    vk_dev_dispatch_t d;
    if (!lookup_queue_dispatch(q, &d) || !d.QueueSubmit) return VK_ERROR_INITIALIZATION_FAILED;
    VkResult rc = d.QueueSubmit(q, cnt, subs, fence);
    if (rc == VK_SUCCESS && subs) {
        for (uint32_t i = 0; i < cnt; ++i) {
            VK_HYB_SEM_SUBMIT((const uint64_t *)subs[i].pWaitSemaphores, subs[i].waitSemaphoreCount,
                              (const uint64_t *)subs[i].pSignalSemaphores, subs[i].signalSemaphoreCount);
        }
    } else if (rc == VK_ERROR_DEVICE_LOST) {
        VK_HYB_TRACE("VK_DEV_LOST", rc, "vkQueueSubmit returned VK_ERROR_DEVICE_LOST q=%p cnt=%u", q, cnt);
    }
    return rc;
}

static VkResult submit2_common(VkQueue q, uint32_t cnt, const vk_submit_info2_t *subs,
                               uint64_t fence, int prefer_khr) {
    vk_dev_dispatch_t d;
    if (!lookup_queue_dispatch(q, &d)) return VK_ERROR_INITIALIZATION_FAILED;
    VkResult (*fn)(VkQueue, uint32_t, const vk_submit_info2_t *, uint64_t) =
        prefer_khr ? (d.QueueSubmit2KHR ? d.QueueSubmit2KHR : d.QueueSubmit2)
                   : (d.QueueSubmit2 ? d.QueueSubmit2 : d.QueueSubmit2KHR);
    if (!fn) return VK_ERROR_INITIALIZATION_FAILED;

    VkResult rc = fn(q, cnt, subs, fence);
    if (rc == VK_SUCCESS && subs) {
        for (uint32_t i = 0; i < cnt; ++i) {
            const vk_submit_info2_t *si = &subs[i];
            if (si->pWaitSemaphoreInfos && si->waitSemaphoreInfoCount > 0) {
                uint32_t off = 0;
                while (off < si->waitSemaphoreInfoCount) {
                    uint64_t batch[64];
                    uint32_t n = si->waitSemaphoreInfoCount - off;
                    if (n > 64U) n = 64U;
                    for (uint32_t k = 0; k < n; ++k) {
                        batch[k] = (uint64_t)si->pWaitSemaphoreInfos[off + k].semaphore;
                    }
                    VK_HYB_SEM_SUBMIT(batch, n, NULL, 0U);
                    off += n;
                }
            }
            if (si->pSignalSemaphoreInfos && si->signalSemaphoreInfoCount > 0) {
                uint32_t off = 0;
                while (off < si->signalSemaphoreInfoCount) {
                    uint64_t batch[64];
                    uint32_t n = si->signalSemaphoreInfoCount - off;
                    if (n > 64U) n = 64U;
                    for (uint32_t k = 0; k < n; ++k) {
                        batch[k] = (uint64_t)si->pSignalSemaphoreInfos[off + k].semaphore;
                    }
                    VK_HYB_SEM_SUBMIT(NULL, 0U, batch, n);
                    off += n;
                }
            }
        }
    } else if (rc == VK_ERROR_DEVICE_LOST) {
        VK_HYB_TRACE("VK_DEV_LOST", rc, "vkQueueSubmit2 returned VK_ERROR_DEVICE_LOST q=%p cnt=%u", q, cnt);
    }
    return rc;
}

static VkResult wrapped_QueueSubmit2(VkQueue q, uint32_t cnt, const vk_submit_info2_t *subs, uint64_t fence) {
    return submit2_common(q, cnt, subs, fence, 0);
}

static VkResult wrapped_QueueSubmit2KHR(VkQueue q, uint32_t cnt, const vk_submit_info2_t *subs, uint64_t fence) {
    return submit2_common(q, cnt, subs, fence, 1);
}

typedef struct vk_sem_fd_bridge_ctx {
    VkDevice dev;
    const vk_sem_get_fd_info_t *info;
    VkResult (*raw_fn)(VkDevice, const vk_sem_get_fd_info_t *, int *);
    VkResult vk_rc;
} vk_sem_fd_bridge_ctx_t;

static int vk_driver_get_sem_fd_cb(uint64_t sem, int *out_fd, void *user) {
    (void)sem;
    vk_sem_fd_bridge_ctx_t *bc = (vk_sem_fd_bridge_ctx_t *)user;
    if (!bc || !bc->raw_fn || !bc->info) return -ENOSYS;
    VkResult rc = bc->raw_fn(bc->dev, bc->info, out_fd);
    bc->vk_rc = rc;
    return (rc == VK_SUCCESS) ? 0 : -EIO;
}

static VkResult wrapped_GetSemaphoreFdKHR(VkDevice dev, const vk_sem_get_fd_info_t *info, int *pFd) {
    vk_dev_dispatch_t d;
    if (!info || !pFd || !lookup_dev_dispatch(dev, &d)) return VK_ERROR_INITIALIZATION_FAILED;
    if (info->handleType != VK_EXT_MEM_HANDLE_SYNC_FD) {
        return d.GetSemaphoreFdKHR ? d.GetSemaphoreFdKHR(dev, info, pFd) : VK_ERROR_INITIALIZATION_FAILED;
    }
    int synth = 0;
    vk_sem_fd_bridge_ctx_t bc = { dev, info, d.GetSemaphoreFdKHR, VK_ERROR_INITIALIZATION_FAILED };
    int rc = VK_HYB_SEM_EXPORT((uint64_t)info->semaphore,
                               vk_driver_get_sem_fd_cb, &bc, pFd, &synth);
    return (rc == 0) ? VK_SUCCESS : bc.vk_rc;
}

typedef int (*pfn_vk_sync_ioctl_hook_t)(int fd, struct sync_file_info *out_sfi, int *out_errno);
typedef int32_t (*pfn_vk_oh_nw_opt_t)(void *window, int code, ...);
static pfn_vk_sync_ioctl_hook_t g_vk_test_sync_ioctl_hook = NULL;
static pfn_vk_oh_nw_opt_t g_vk_panvk_nw_opt_resolved = NULL;
static pfn_vk_oh_nw_opt_t g_vk_test_nw_opt_hook = NULL;
static pthread_mutex_t g_vk_panvk_nw_lock = PTHREAD_MUTEX_INITIALIZER;

static pfn_vk_oh_nw_opt_t resolve_vk_panvk_nw_handle_opt(void) {
    pfn_vk_oh_nw_opt_t hook = __atomic_load_n(&g_vk_test_nw_opt_hook, __ATOMIC_ACQUIRE);
    if (hook) return hook;
    pfn_vk_oh_nw_opt_t fn = __atomic_load_n(&g_vk_panvk_nw_opt_resolved, __ATOMIC_ACQUIRE);
    if (fn) return fn;
    pthread_mutex_lock(&g_vk_panvk_nw_lock);
    fn = g_vk_panvk_nw_opt_resolved;
    if (!fn) {
        void *sym = dlsym(RTLD_DEFAULT, "OH_NativeWindow_NativeWindowHandleOpt");
        if (!sym) {
            const char *libs[2] = { "libnative_window.so", "libsurface.z.so" };
            for (size_t i = 0; i < 2U && !sym; ++i) {
                void *lh = dlopen(libs[i], RTLD_LAZY | RTLD_LOCAL);
                if (lh) sym = dlsym(lh, "OH_NativeWindow_NativeWindowHandleOpt");
            }
        }
        fn = (pfn_vk_oh_nw_opt_t)sym;
        __atomic_store_n(&g_vk_panvk_nw_opt_resolved, fn, __ATOMIC_RELEASE);
    }
    pthread_mutex_unlock(&g_vk_panvk_nw_lock);
    return fn;
}

/* W48-P1 Defense Gate (Vulkan): When !g_vk_use_mali falls back to PanVK, inject
 * DIJUN_HBM_USE_CPU_READ on OHNativeWindow / swapchain usage so PanVK surfaces
 * strictly allocate LINEAR (mod=0, scramble=0) buffers.
 * U-2 opt-in: setting DIJUN_PANVK_ALLOW_AFBC=1 skips this override so
 * Mesa 27.0 + Kraid can negotiate native hardware AFBC surfaces. */
static void panvk_vk_force_linear_window_usage(void *oh_nw) {
    if (!oh_nw) return;
    if (dijun_panvk_allow_afbc_enabled()) return;
    pfn_vk_oh_nw_opt_t nw_opt = resolve_vk_panvk_nw_handle_opt();
    if (!nw_opt) return;
    uint64_t cur_u = 0ULL;
    (void)nw_opt(oh_nw, DIJUN_OHOS_GET_USAGE, &cur_u);
    (void)nw_opt(oh_nw, DIJUN_OHOS_SET_USAGE, cur_u | DIJUN_HBM_USE_CPU_READ);
}

/* W48-P4: Unified SYNC_IOC_FILE_INFO gate on ALL external semaphore / fence fd imports.
 * Intercepts non-sync_file fds (e.g. synthesized eventfd, pipe, socket, bad fd) AND
 * already-signaled / errored fences BEFORE they enter mali_kbase KCPU fence wait and
 * trigger VK_ERROR_DEVICE_LOST killing render_service. Consumes open fds with fd_delta == 0. */
static int dijun_vk_sanitize_sync_fd_take_ownership(int fd, const char *caller) {
    if (fd < 0) {
        return -1;
    }
    struct sync_file_info sfi;
    memset(&sfi, 0, sizeof(sfi));
    int rc = 0;
    int err = 0;
    pfn_vk_sync_ioctl_hook_t hook = __atomic_load_n(&g_vk_test_sync_ioctl_hook, __ATOMIC_ACQUIRE);
    if (hook) {
        rc = hook(fd, &sfi, &err);
    } else {
        rc = ioctl(fd, SYNC_IOC_FILE_INFO, &sfi);
        err = (rc != 0) ? errno : 0;
    }
    if (rc != 0) {
        VK_HYB_TRACE("VK_SYNC_BAD_FD", fd,
                     "%s rejected non-sync_file fd=%d errno=%d -> pre-signaled (-1)",
                     caller ? caller : "vk_sync", fd, err);
        if (err != EBADF) {
            close(fd);
        }
        return -1;
    }
    if (sfi.status != 0) {
        if (sfi.status < 0) {
            VK_HYB_TRACE("VK_SYNC_ERR_FD", sfi.status,
                         "%s intercepted errored sync_file fd=%d status=%d -> pre-signaled (-1)",
                         caller ? caller : "vk_sync", fd, (int)sfi.status);
        }
        close(fd);
        return -1;
    }
    return fd;
}

static VkResult wrapped_ImportSemaphoreFdKHR(VkDevice dev, const vk_import_sem_fd_info_t *info) {
    vk_dev_dispatch_t d;
    if (!info || !lookup_dev_dispatch(dev, &d) || !d.ImportSemaphoreFdKHR) {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    vk_import_sem_fd_info_t local_info = *info;
    if (local_info.fd >= 0 && local_info.handleType == (int32_t)VK_EXT_MEM_HANDLE_SYNC_FD) {
        local_info.fd = dijun_vk_sanitize_sync_fd_take_ownership(local_info.fd, "vkImportSemaphoreFdKHR");
    }
    VkResult rc = d.ImportSemaphoreFdKHR(dev, &local_info);
    if (rc == VK_SUCCESS && local_info.semaphore) {
        uint64_t s = (uint64_t)local_info.semaphore;
        VK_HYB_SEM_SUBMIT(NULL, 0U, &s, 1U);
    } else if (rc == VK_ERROR_DEVICE_LOST) {
        VK_HYB_TRACE("VK_DEV_LOST", rc, "vkImportSemaphoreFdKHR returned VK_ERROR_DEVICE_LOST dev=%p", dev);
    }
    return rc;
}

static VkResult wrapped_ImportFenceFdKHR(VkDevice dev, const vk_import_fence_fd_info_t *info) {
    vk_dev_dispatch_t d;
    if (!info || !lookup_dev_dispatch(dev, &d) || !d.ImportFenceFdKHR) {
        return VK_ERROR_EXTENSION_NOT_PRESENT;
    }
    vk_import_fence_fd_info_t local_info = *info;
    if (local_info.fd >= 0 &&
        (local_info.handleType == (int32_t)VK_EXT_FENCE_HANDLE_SYNC_FD ||
         local_info.handleType == (int32_t)VK_EXT_MEM_HANDLE_SYNC_FD)) {
        local_info.fd = dijun_vk_sanitize_sync_fd_take_ownership(local_info.fd, "vkImportFenceFdKHR");
    }
    VkResult rc = d.ImportFenceFdKHR(dev, &local_info);
    if (rc == VK_ERROR_DEVICE_LOST) {
        VK_HYB_TRACE("VK_DEV_LOST", rc, "vkImportFenceFdKHR returned VK_ERROR_DEVICE_LOST dev=%p", dev);
    }
    return rc;
}

static VkResult wrapped_GetSwapchainGrallocUsageOHOS(VkDevice dev, int32_t vk_fmt, VkFlags img_usage, uint64_t *ohos_usage) {
    vk_dev_dispatch_t d;
    if (!ohos_usage || !lookup_dev_dispatch(dev, &d)) {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    if (d.GetSwapchainUsage2ANDROID) {
        uint64_t and_cons = 0ULL;
        uint64_t and_prod = 0ULL;
        /* OS4 libGLES_mali.so::vkGetSwapchainGrallocUsage2ANDROID (@ 0xf4a4c4) takes 6 args:
         * (VkDevice, VkFormat, VkImageUsageFlags, VkSwapchainImageUsageFlagsANDROID,
         *  uint64_t *grallocConsumerUsage [x4], uint64_t *grallocProducerUsage [x5]).
         * Always pass valid stack pointers for both x4 & x5, then OR consumer|producer! */
        VkResult rc = d.GetSwapchainUsage2ANDROID(dev, vk_fmt, img_usage, 0U, &and_cons, &and_prod);
        if (rc == VK_SUCCESS) {
            *ohos_usage = VK_HYB_USAGE_AND_TO_OH(and_cons | and_prod);
        }
        return rc;
    }
    if (d.GetSwapchainUsageANDROID) {
        int and_u32 = 0;
        VkResult rc = d.GetSwapchainUsageANDROID(dev, vk_fmt, img_usage, &and_u32);
        if (rc == VK_SUCCESS) {
            *ohos_usage = VK_HYB_USAGE_AND_TO_OH((uint64_t)(uint32_t)and_u32);
        }
        return rc;
    }
    return VK_ERROR_EXTENSION_NOT_PRESENT;
}

static VkResult wrapped_GetSwapchainGrallocUsage2ANDROID(VkDevice dev, int32_t vk_fmt,
                                                         VkFlags img_usage, VkFlags sc_usage,
                                                         uint64_t *gralloc_cons, uint64_t *gralloc_prod) {
    vk_dev_dispatch_t d;
    if (!lookup_dev_dispatch(dev, &d) || !d.GetSwapchainUsage2ANDROID) {
        return VK_ERROR_EXTENSION_NOT_PRESENT;
    }
    uint64_t local_cons = 0ULL;
    uint64_t local_prod = 0ULL;
    VkResult rc = d.GetSwapchainUsage2ANDROID(dev, vk_fmt, img_usage, sc_usage, &local_cons, &local_prod);
    if (rc == VK_SUCCESS) {
        if (gralloc_cons) *gralloc_cons = local_cons;
        if (gralloc_prod) *gralloc_prod = local_prod;
    }
    return rc;
}

static VkResult wrapped_GetSwapchainGrallocUsageANDROID(VkDevice dev, int32_t vk_fmt,
                                                        VkFlags img_usage, int *gralloc_u32) {
    vk_dev_dispatch_t d;
    if (!lookup_dev_dispatch(dev, &d)) {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    if (d.GetSwapchainUsageANDROID) {
        int local_u32 = 0;
        VkResult rc = d.GetSwapchainUsageANDROID(dev, vk_fmt, img_usage, &local_u32);
        if (rc == VK_SUCCESS && gralloc_u32) *gralloc_u32 = local_u32;
        return rc;
    }
    if (d.GetSwapchainUsage2ANDROID) {
        uint64_t c = 0ULL;
        uint64_t p = 0ULL;
        VkResult rc = d.GetSwapchainUsage2ANDROID(dev, vk_fmt, img_usage, 0U, &c, &p);
        if (rc == VK_SUCCESS && gralloc_u32) *gralloc_u32 = (int)(uint32_t)(c | p);
        return rc;
    }
    return VK_ERROR_EXTENSION_NOT_PRESENT;
}

static VkResult wrapped_AcquireImageOHOS(VkDevice dev, VkImage img, int nativeFenceFd, VkSemaphore sem, uint64_t fence) {
    vk_dev_dispatch_t d;
    if (!lookup_dev_dispatch(dev, &d) || !d.AcquireImageANDROID) return VK_ERROR_INITIALIZATION_FAILED;
    int safe_fd = dijun_vk_sanitize_sync_fd_take_ownership(nativeFenceFd, "vkAcquireImageOHOS");
    VkResult rc = d.AcquireImageANDROID(dev, img, safe_fd, sem, fence);
    if (rc == VK_SUCCESS && sem) {
        uint64_t s = (uint64_t)sem;
        VK_HYB_SEM_SUBMIT(NULL, 0, &s, 1);
    } else if (rc == VK_ERROR_DEVICE_LOST) {
        VK_HYB_TRACE("VK_DEV_LOST", rc, "vkAcquireImageOHOS returned VK_ERROR_DEVICE_LOST dev=%p", dev);
    }
    return rc;
}

/* Official OHOS SDK vulkan_ohos.h declares PFN_vkSetNativeFenceFdOpenHarmony with 4 arguments
 * (VkDevice device, int32_t nativeFenceFd, VkSemaphore semaphore, VkFence fence) - no VkImage!
 * Real OS4 libGLES_mali.so::vkAcquireImageANDROID validates VkImage != VK_NULL_HANDLE, so route
 * swapchain-less 4-arg calls directly through ImportSemaphoreFdKHR + ImportFenceFdKHR while
 * preserving strict SYNC_IOC_FILE_INFO sanitization and fd_delta == 0 ownership semantics. */
static VkResult wrapped_SetNativeFenceFdOpenHarmony(VkDevice dev, int nativeFenceFd, VkSemaphore sem, uint64_t fence) {
    vk_dev_dispatch_t d;
    if (!lookup_dev_dispatch(dev, &d)) {
        if (nativeFenceFd >= 0) {
            (void)dijun_vk_sanitize_sync_fd_take_ownership(nativeFenceFd, "vkSetNativeFenceFdOpenHarmony");
        }
        return VK_ERROR_INITIALIZATION_FAILED;
    }

    int safe_fd = dijun_vk_sanitize_sync_fd_take_ownership(nativeFenceFd, "vkSetNativeFenceFdOpenHarmony");
    if (!sem && !fence) {
        if (safe_fd >= 0) {
            close(safe_fd);
        }
        return VK_SUCCESS;
    }

    /* Prefer direct KHR sync_fd import to avoid VkImage==NULL rejection in Mali vkAcquireImageANDROID */
    int can_import_sem   = (!sem   || d.ImportSemaphoreFdKHR != NULL);
    int can_import_fence = (!fence || d.ImportFenceFdKHR != NULL);
    if (can_import_sem && can_import_fence) {
        int sem_fd = -1;
        int fence_fd = -1;
        if (sem && fence) {
            sem_fd = safe_fd;
            if (safe_fd >= 0) {
                fence_fd = fcntl(safe_fd, F_DUPFD_CLOEXEC, 0);
                if (fence_fd < 0) {
                    close(safe_fd);
                    return VK_ERROR_OUT_OF_HOST_MEMORY;
                }
            }
        } else if (sem) {
            sem_fd = safe_fd;
        } else {
            fence_fd = safe_fd;
        }

        if (sem) {
            vk_import_sem_fd_info_t sinfo;
            memset(&sinfo, 0, sizeof(sinfo));
            sinfo.sType = VK_STYPE_IMPORT_SEMAPHORE_FD_INFO_KHR;
            sinfo.semaphore = sem;
            sinfo.flags = VK_SEMAPHORE_IMPORT_TEMPORARY_BIT;
            sinfo.handleType = (int32_t)VK_EXT_MEM_HANDLE_SYNC_FD;
            sinfo.fd = sem_fd;
            VkResult src = d.ImportSemaphoreFdKHR(dev, &sinfo);
            if (src != VK_SUCCESS) {
                /* Per VK_KHR_external_semaphore_fd, failed import does NOT transfer fd ownership. */
                if (sem_fd >= 0) {
                    close(sem_fd);
                }
                if (fence_fd >= 0) {
                    close(fence_fd);
                }
                if (src == VK_ERROR_DEVICE_LOST) {
                    VK_HYB_TRACE("VK_DEV_LOST", src, "vkSetNativeFenceFdOpenHarmony(sem) returned VK_ERROR_DEVICE_LOST dev=%p", dev);
                }
                return src;
            }
            uint64_t s = (uint64_t)sem;
            VK_HYB_SEM_SUBMIT(NULL, 0U, &s, 1U);
        }

        if (fence) {
            vk_import_fence_fd_info_t finfo;
            memset(&finfo, 0, sizeof(finfo));
            finfo.sType = VK_STYPE_IMPORT_FENCE_FD_INFO_KHR;
            finfo.fence = fence;
            finfo.flags = VK_FENCE_IMPORT_TEMPORARY_BIT;
            finfo.handleType = (int32_t)VK_EXT_FENCE_HANDLE_SYNC_FD;
            finfo.fd = fence_fd;
            VkResult frc = d.ImportFenceFdKHR(dev, &finfo);
            if (frc != VK_SUCCESS && fence_fd >= 0) {
                /* Per VK_KHR_external_fence_fd, failed import does NOT transfer fd ownership. */
                close(fence_fd);
            }
            if (frc == VK_ERROR_DEVICE_LOST) {
                VK_HYB_TRACE("VK_DEV_LOST", frc, "vkSetNativeFenceFdOpenHarmony(fence) returned VK_ERROR_DEVICE_LOST dev=%p", dev);
            }
            return frc;
        }
        return VK_SUCCESS;
    }

    if (!d.AcquireImageANDROID) {
        if (safe_fd >= 0) {
            close(safe_fd);
        }
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    VkResult rc = d.AcquireImageANDROID(dev, 0ULL, safe_fd, sem, fence);
    if (rc == VK_SUCCESS && sem) {
        uint64_t s = (uint64_t)sem;
        VK_HYB_SEM_SUBMIT(NULL, 0U, &s, 1U);
    }
    return rc;
}

static VkResult wrapped_QueueSignalReleaseImageOHOS(VkQueue q, uint32_t waitCnt, const VkSemaphore *pWaits,
                                                    VkImage img, int *pFenceFd) {
    vk_dev_dispatch_t d;
    if (!lookup_queue_dispatch(q, &d) || !d.QueueSignalReleaseImageANDROID) {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    VkResult rc = d.QueueSignalReleaseImageANDROID(q, waitCnt, pWaits, img, pFenceFd);
    if (rc == VK_SUCCESS) {
        if (pFenceFd != NULL && *pFenceFd >= 0) {
            *pFenceFd = dijun_vk_sanitize_sync_fd_take_ownership(*pFenceFd, "vkQueueSignalReleaseImageOHOS");
        }
        if (pWaits && waitCnt > 0) {
            VK_HYB_SEM_SUBMIT((const uint64_t *)pWaits, waitCnt, NULL, 0);
        }
    } else if (rc == VK_ERROR_DEVICE_LOST) {
        VK_HYB_TRACE("VK_DEV_LOST", rc, "vkQueueSignalReleaseImageOHOS returned VK_ERROR_DEVICE_LOST q=%p", q);
    }
    return rc;
}

static VkResult wrapped_GetNativeBufferPropertiesOHOS(VkDevice dev, const void *oh_nb, vk_nb_props_t *props) {
    vk_dev_dispatch_t d;
    if (!oh_nb || !props || !lookup_dev_dispatch(dev, &d) || !d.GetAHBPropsANDROID) {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    bionic_AHardwareBuffer_t *ahb = VK_HYB_WRAP_NB((void *)oh_nb, NULL);
    if (!ahb) return VK_ERROR_INITIALIZATION_FAILED;
    pnext_patch_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    vk_nb_props_t local_props = *props;
    local_props.sType = VK_STYPE_AHB_PROPERTIES_ANDROID;
    local_props.pNext = (void *)translate_pnext_ohos_to_android(props->pNext, &ctx);
    if (ctx.translate_failed) {
        void (*ahb_rel)(bionic_AHardwareBuffer_t *) =
            (void (*)(bionic_AHardwareBuffer_t *))VK_HYB_WSI_LOOKUP("AHardwareBuffer_release");
        if (ahb_rel) ahb_rel(ahb);
        patch_ctx_sync_out_and_cleanup(&ctx);
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    VkResult rc = d.GetAHBPropsANDROID(dev, ahb, &local_props);
    if (rc == VK_SUCCESS) {
        props->allocationSize = local_props.allocationSize;
        props->memoryTypeBits = local_props.memoryTypeBits;
    }
    void (*ahb_rel)(bionic_AHardwareBuffer_t *) =
        (void (*)(bionic_AHardwareBuffer_t *))VK_HYB_WSI_LOOKUP("AHardwareBuffer_release");
    if (ahb_rel) ahb_rel(ahb);
    patch_ctx_sync_out_and_cleanup(&ctx);
    return rc;
}

static VkResult wrapped_GetMemoryNativeBufferOHOS(VkDevice dev, const vk_mem_get_nb_node_t *info, void **out_nb) {
    vk_dev_dispatch_t d;
    if (!info || !out_nb || !lookup_dev_dispatch(dev, &d) || !d.GetMemAHBANDROID) {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    vk_mem_get_nb_node_t ainfo = *info;
    ainfo.sType = VK_STYPE_MEMORY_GET_AHB_INFO_ANDROID;
    void *ahb = NULL;
    VkResult rc = d.GetMemAHBANDROID(dev, &ainfo, &ahb);
    if (rc != VK_SUCCESS) {
        return rc;
    }
    *out_nb = NULL;
    if (!ahb) {
        return VK_ERROR_INVALID_EXTERNAL_HANDLE;
    }
    void (*ahb_rel)(bionic_AHardwareBuffer_t *) =
        (void (*)(bionic_AHardwareBuffer_t *))VK_HYB_WSI_LOOKUP("AHardwareBuffer_release");
    void *nb = VK_HYB_UNWRAP_NB((bionic_AHardwareBuffer_t *)ahb);
    if (!nb) {
        if (ahb_rel) ahb_rel((bionic_AHardwareBuffer_t *)ahb);
        return VK_ERROR_INVALID_EXTERNAL_HANDLE;
    }
    if (!ahb_rel) {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    const dijun_ohos_surface_ops_t *ops = vk_hyb_get_wsi_ops();
    if (!ops || !ops->nb_ref) {
        ahb_rel((bionic_AHardwareBuffer_t *)ahb);
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    /* Acquire a caller-owned OH_NativeBuffer reference BEFORE releasing the AHB reference
     * returned by vkGetMemoryAndroidHardwareBufferANDROID so refs==1 cannot drop to 0 first. */
    if (ops->nb_ref(nb) != 0) {
        ahb_rel((bionic_AHardwareBuffer_t *)ahb);
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    }
    ahb_rel((bionic_AHardwareBuffer_t *)ahb);
    *out_nb = nb;
    return VK_SUCCESS;
}

/* Wave F3-GFX (4e) + R8-r10 Stage 1E (R10-P0-4):
 * Strict Class A whitelist of binary-verified, zero-side-effect Huawei vendor Vulkan
 * extensions (only advisory hints and stateless fault query). ALL Class B/C/D extensions
 * (HPS, Maleoon PipelineTable/DescriptorSetTable/RenderNodeTree, ObjectGroup, DataGraph,
 * ResourceHeap/VQMA, SamplerMultiplaneConversion, TaskBegin/End, vkGetPerFrameLoad) MUST
 * strictly return NULL (never spoof stateful or hardware-dependent extensions).
 *
 * Verified ABIs from donor130 librender_service.z.so & libddgr.z.so:
 *   1. vkSetFrontWindowStatusHUAWEI (librender_service.z.so:0x6e1240):
 *        VkResult (VkDevice device, uint32_t status, const char *appName)
 *   2. vkSetMemoryPoolSizeHUAWEI (libddgr.z.so:0x251278 ImageManager::TryCleaning):
 *        void (VkDevice device, uint32_t poolSize)
 *   3. vkCmdSetOpaqueRegionHUAWEI (libddgr.z.so:0x5a0b74 CommandBuilderVk::SetOpaqueRegion):
 *        void (VkCommandBuffer cmdBuf, uint32_t rectCount, const VkRect2D *pRects)
 *   4. vkGetDeviceFaultStatusHUAWEI (libddgr.z.so:0x1b4178 / 0x24f894 / 0x267148):
 *        VkResult (VkDevice device, VkDeviceFaultStatusHUAWEI *pFaultStatus)
 *        where struct size == 24B (sType=0x7fffffc2 @ +0x00, pNext @ +0x08, uint8_t isFault @ +0x10).
 *        Note: real GPU faults still surface via Mali VK_ERROR_DEVICE_LOST on queue/wait calls. */
typedef struct vk_device_fault_status_huawei {
    int32_t  sType;
    void    *pNext;
    uint8_t  isFault;
    uint8_t  reserved[7];
} vk_device_fault_status_huawei_t;

_Static_assert(sizeof(vk_device_fault_status_huawei_t) == 24U,
               "VkDeviceFaultStatusHUAWEI ABI size must be 24B");
_Static_assert(offsetof(vk_device_fault_status_huawei_t, isFault) == 16U,
               "VkDeviceFaultStatusHUAWEI::isFault offset must be 0x10");

static VkResult wrapped_SetFrontWindowStatusHUAWEI(VkDevice device,
                                                   uint32_t status,
                                                   const char *app_name) {
    (void)device;
    (void)status;
    (void)app_name;
    return VK_SUCCESS;
}

static void wrapped_SetMemoryPoolSizeHUAWEI(VkDevice device, uint32_t pool_size) {
    (void)device;
    (void)pool_size;
}

static void wrapped_CmdSetOpaqueRegionHUAWEI(void *cmd_buf,
                                             uint32_t rect_count,
                                             const void *p_rects) {
    (void)cmd_buf;
    (void)rect_count;
    (void)p_rects;
}

static VkResult wrapped_GetDeviceFaultStatusHUAWEI(VkDevice device,
                                                   vk_device_fault_status_huawei_t *p_fault_status) {
    if (!device || !p_fault_status) {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    p_fault_status->isFault = 0U;
    return VK_SUCCESS;
}

static int is_huawei_vendor_vk_name(const char *pName) {
    if (!pName) return 0;
    size_t len = strlen(pName);
    if (len >= 6U && strcmp(pName + (len - 6U), "HUAWEI") == 0) {
        return 1;
    }
    if (strcmp(pName, "vkGetPerFrameLoad") == 0) {
        return 1;
    }
    return 0;
}

static PFN_vkVoidFunction resolve_class_a_huawei_proc(const char *pName) {
    if (!pName) return NULL;
    if (strcmp(pName, "vkSetFrontWindowStatusHUAWEI") == 0) {
        return (PFN_vkVoidFunction)wrapped_SetFrontWindowStatusHUAWEI;
    }
    if (strcmp(pName, "vkSetMemoryPoolSizeHUAWEI") == 0) {
        return (PFN_vkVoidFunction)wrapped_SetMemoryPoolSizeHUAWEI;
    }
    if (strcmp(pName, "vkCmdSetOpaqueRegionHUAWEI") == 0) {
        return (PFN_vkVoidFunction)wrapped_CmdSetOpaqueRegionHUAWEI;
    }
    if (strcmp(pName, "vkGetDeviceFaultStatusHUAWEI") == 0) {
        return (PFN_vkVoidFunction)wrapped_GetDeviceFaultStatusHUAWEI;
    }
    return NULL;
}

static PFN_vkVoidFunction wrapped_GetDeviceProcAddr(VkDevice dev, const char *pName) {
    if (!pName) return NULL;
    vk_dev_dispatch_t d;
    int have_d = lookup_dev_dispatch(dev, &d);
    PFN_vkVoidFunction (*gdpa)(VkDevice, const char *) =
        (have_d && d.GetDeviceProcAddr) ? d.GetDeviceProcAddr :
        __atomic_load_n(&g_raw_GetDeviceProcAddr, __ATOMIC_ACQUIRE);
    if (!gdpa) return NULL;

    if (strcmp(pName, "vkGetDeviceProcAddr") == 0) return (PFN_vkVoidFunction)wrapped_GetDeviceProcAddr;
    if (strcmp(pName, "vkDestroyDevice") == 0) return (PFN_vkVoidFunction)wrapped_DestroyDevice;
    if (strcmp(pName, "vkGetDeviceQueue") == 0) return (PFN_vkVoidFunction)wrapped_GetDeviceQueue;
    if (strcmp(pName, "vkGetDeviceQueue2") == 0) {
        return (have_d && d.GetDeviceQueue2) ? (PFN_vkVoidFunction)wrapped_GetDeviceQueue2 : NULL;
    }
    if (strcmp(pName, "vkCreateImage") == 0) return (PFN_vkVoidFunction)wrapped_CreateImage;
    if (strcmp(pName, "vkDestroyImage") == 0) {
        return (have_d && d.DestroyImage) ? (PFN_vkVoidFunction)wrapped_DestroyImage : NULL;
    }
    if (strcmp(pName, "vkAllocateMemory") == 0) return (PFN_vkVoidFunction)wrapped_AllocateMemory;
    if (strcmp(pName, "vkFreeMemory") == 0) {
        return (have_d && d.FreeMemory) ? (PFN_vkVoidFunction)wrapped_FreeMemory : NULL;
    }
    if (strcmp(pName, "vkCreateSamplerYcbcrConversion") == 0) {
        return (have_d && (d.CreateSamplerYcbcrConversion || d.CreateSamplerYcbcrConversionKHR))
            ? (PFN_vkVoidFunction)wrapped_CreateSamplerYcbcrConversion : NULL;
    }
    if (strcmp(pName, "vkCreateSamplerYcbcrConversionKHR") == 0) {
        return (have_d && (d.CreateSamplerYcbcrConversionKHR || d.CreateSamplerYcbcrConversion))
            ? (PFN_vkVoidFunction)wrapped_CreateSamplerYcbcrConversionKHR : NULL;
    }
    if (strcmp(pName, "vkDestroySamplerYcbcrConversion") == 0) {
        return (have_d && (d.DestroySamplerYcbcrConversion || d.DestroySamplerYcbcrConversionKHR))
            ? (PFN_vkVoidFunction)wrapped_DestroySamplerYcbcrConversion : NULL;
    }
    if (strcmp(pName, "vkDestroySamplerYcbcrConversionKHR") == 0) {
        return (have_d && (d.DestroySamplerYcbcrConversionKHR || d.DestroySamplerYcbcrConversion))
            ? (PFN_vkVoidFunction)wrapped_DestroySamplerYcbcrConversionKHR : NULL;
    }
    if (strcmp(pName, "vkCreateSemaphore") == 0) return (PFN_vkVoidFunction)wrapped_CreateSemaphore;
    if (strcmp(pName, "vkDestroySemaphore") == 0) return (PFN_vkVoidFunction)wrapped_DestroySemaphore;
    if (strcmp(pName, "vkQueueSubmit") == 0) return (PFN_vkVoidFunction)wrapped_QueueSubmit;
    if (strcmp(pName, "vkQueueSubmit2") == 0) {
        return (have_d && (d.QueueSubmit2 || d.QueueSubmit2KHR)) ? (PFN_vkVoidFunction)wrapped_QueueSubmit2 : NULL;
    }
    if (strcmp(pName, "vkQueueSubmit2KHR") == 0) {
        return (have_d && (d.QueueSubmit2KHR || d.QueueSubmit2)) ? (PFN_vkVoidFunction)wrapped_QueueSubmit2KHR : NULL;
    }
    if (strcmp(pName, "vkGetSemaphoreFdKHR") == 0) return (PFN_vkVoidFunction)wrapped_GetSemaphoreFdKHR;
    if (strcmp(pName, "vkImportSemaphoreFdKHR") == 0) return (PFN_vkVoidFunction)wrapped_ImportSemaphoreFdKHR;
    if (strcmp(pName, "vkImportFenceFdKHR") == 0) {
        return (have_d && d.ImportFenceFdKHR) ? (PFN_vkVoidFunction)wrapped_ImportFenceFdKHR : NULL;
    }
    if (strcmp(pName, "vkGetSwapchainGrallocUsageOHOS") == 0 ||
        strcmp(pName, "vkGetSwapchainGrallocUsageOpenHarmony") == 0) {
        return (PFN_vkVoidFunction)wrapped_GetSwapchainGrallocUsageOHOS;
    }
    if (strcmp(pName, "vkGetSwapchainGrallocUsage2ANDROID") == 0) {
        return (PFN_vkVoidFunction)wrapped_GetSwapchainGrallocUsage2ANDROID;
    }
    if (strcmp(pName, "vkGetSwapchainGrallocUsageANDROID") == 0) {
        return (PFN_vkVoidFunction)wrapped_GetSwapchainGrallocUsageANDROID;
    }
    if (strcmp(pName, "vkAcquireImageOHOS") == 0 ||
        strcmp(pName, "vkAcquireImageANDROID") == 0) {
        return (PFN_vkVoidFunction)wrapped_AcquireImageOHOS;
    }
    if (strcmp(pName, "vkSetNativeFenceFdOpenHarmony") == 0) {
        return (PFN_vkVoidFunction)wrapped_SetNativeFenceFdOpenHarmony;
    }
    if (strcmp(pName, "vkQueueSignalReleaseImageOHOS") == 0 ||
        strcmp(pName, "vkQueueSignalReleaseImageANDROID") == 0 ||
        strcmp(pName, "vkGetNativeFenceFdOpenHarmony") == 0) {
        return (PFN_vkVoidFunction)wrapped_QueueSignalReleaseImageOHOS;
    }
    if (strcmp(pName, "vkGetNativeBufferPropertiesOHOS") == 0) return (PFN_vkVoidFunction)wrapped_GetNativeBufferPropertiesOHOS;
    if (strcmp(pName, "vkGetMemoryNativeBufferOHOS") == 0) return (PFN_vkVoidFunction)wrapped_GetMemoryNativeBufferOHOS;
    if (is_huawei_vendor_vk_name(pName)) return resolve_class_a_huawei_proc(pName);

    void *raw = (void *)gdpa(dev, pName);
    return (PFN_vkVoidFunction)wrap_vk_fn_if_needed(raw);
}

static PFN_vkVoidFunction resolve_shared_physdev_proc(VkInstance instance, const char *pName) {
    if (!pName) return NULL;
    if (strcmp(pName, "vkGetPhysicalDeviceProperties2") == 0) {
        void (*raw)(VkPhysicalDevice, void *) = __atomic_load_n(&g_raw_GetPhysDevProps2, __ATOMIC_ACQUIRE);
        if (!g_vk_test_mock_mode) {
            raw = (void (*)(VkPhysicalDevice, void *))mali_gipa_wrapped(instance, "vkGetPhysicalDeviceProperties2");
            __atomic_store_n(&g_raw_GetPhysDevProps2, raw, __ATOMIC_RELEASE);
        }
        return raw ? (PFN_vkVoidFunction)wrapped_GetPhysicalDeviceProperties2 : NULL;
    }
    if (strcmp(pName, "vkGetPhysicalDeviceProperties2KHR") == 0) {
        void (*raw)(VkPhysicalDevice, void *) = __atomic_load_n(&g_raw_GetPhysDevProps2KHR, __ATOMIC_ACQUIRE);
        if (!g_vk_test_mock_mode) {
            raw = (void (*)(VkPhysicalDevice, void *))mali_gipa_wrapped(instance, "vkGetPhysicalDeviceProperties2KHR");
            __atomic_store_n(&g_raw_GetPhysDevProps2KHR, raw, __ATOMIC_RELEASE);
        }
        return raw ? (PFN_vkVoidFunction)wrapped_GetPhysicalDeviceProperties2KHR : NULL;
    }
    if (strcmp(pName, "vkGetPhysicalDeviceImageFormatProperties2") == 0) {
        VkResult (*raw)(VkPhysicalDevice, const void *, void *) =
            __atomic_load_n(&g_raw_GetPhysDevImgFmtProps2, __ATOMIC_ACQUIRE);
        if (!g_vk_test_mock_mode) {
            raw = (VkResult (*)(VkPhysicalDevice, const void *, void *))
                mali_gipa_wrapped(instance, "vkGetPhysicalDeviceImageFormatProperties2");
            __atomic_store_n(&g_raw_GetPhysDevImgFmtProps2, raw, __ATOMIC_RELEASE);
        }
        return raw ? (PFN_vkVoidFunction)wrapped_GetPhysicalDeviceImageFormatProperties2 : NULL;
    }
    if (strcmp(pName, "vkGetPhysicalDeviceImageFormatProperties2KHR") == 0) {
        VkResult (*raw)(VkPhysicalDevice, const void *, void *) =
            __atomic_load_n(&g_raw_GetPhysDevImgFmtProps2KHR, __ATOMIC_ACQUIRE);
        if (!g_vk_test_mock_mode) {
            raw = (VkResult (*)(VkPhysicalDevice, const void *, void *))
                mali_gipa_wrapped(instance, "vkGetPhysicalDeviceImageFormatProperties2KHR");
            __atomic_store_n(&g_raw_GetPhysDevImgFmtProps2KHR, raw, __ATOMIC_RELEASE);
        }
        return raw ? (PFN_vkVoidFunction)wrapped_GetPhysicalDeviceImageFormatProperties2KHR : NULL;
    }
    return NULL;
}

/* 3 Official OHOS Vulkan ICD exports */
DIJUN_VK_ICD_EXPORT VkResult vk_icdNegotiateLoaderICDInterfaceVersion(uint32_t *pSupportedVersion) {
    ensure_vk_init();
    if (!g_vk_use_mali) {
        return g_fb_neg ? g_fb_neg(pSupportedVersion) : VK_ERROR_INITIALIZATION_FAILED;
    }
    if (pSupportedVersion && *pSupportedVersion > 5U) {
        *pSupportedVersion = 5U;
    }
    return VK_SUCCESS;
}

static PFN_vkVoidFunction (*g_fb_raw_gdpa)(VkDevice, const char *) = NULL;
static VkResult (*g_fb_raw_create_surf_ohos)(VkInstance, const vk_ohos_surf_ci_t *, const void *, uint64_t *) = NULL;
static VkResult (*g_fb_raw_swapchain_usage_ohos)(VkDevice, int32_t, VkFlags, uint64_t *) = NULL;
static VkResult (*g_fb_raw_enum_dev_ext)(VkPhysicalDevice, const char *, uint32_t *, vk_ext_prop_t *) = NULL;
static VkResult (*g_fb_raw_create_dev)(VkPhysicalDevice, const vk_device_create_info_t *, const void *, VkDevice *) = NULL;
static void (*g_fb_raw_get_pd_feats2)(VkPhysicalDevice, void *) = NULL;
static void (*g_fb_raw_get_pd_feats2_khr)(VkPhysicalDevice, void *) = NULL;
static void (*g_fb_raw_get_pd_props2)(VkPhysicalDevice, void *) = NULL;
static void (*g_fb_raw_get_pd_props2_khr)(VkPhysicalDevice, void *) = NULL;

/* Exact Vulkan 1.4 sType values & layouts for PanVK RTUv2 DENY filtering (P2-2) */
#define DIJUN_VK_STYPE_PD_ACCEL_STRUCT_FEATURES_KHR  1000150013
#define DIJUN_VK_STYPE_PD_ACCEL_STRUCT_PROPS_KHR     1000150014
#define DIJUN_VK_STYPE_PD_RAY_QUERY_FEATURES_KHR     1000348013
#define DIJUN_VK_STYPE_PD_DESC_BUF_PROPS_EXT         1000316000

typedef struct dijun_vk_as_features_khr {
    int32_t  sType;
    void    *pNext;
    uint32_t accelerationStructure;
    uint32_t accelerationStructureCaptureReplay;
    uint32_t accelerationStructureIndirectBuild;
    uint32_t accelerationStructureHostCommands;
    uint32_t descriptorBindingAccelerationStructureUpdateAfterBind;
} dijun_vk_as_features_khr_t;

typedef struct dijun_vk_rq_features_khr {
    int32_t  sType;
    void    *pNext;
    uint32_t rayQuery;
} dijun_vk_rq_features_khr_t;

typedef struct dijun_vk_as_props_khr {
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
} dijun_vk_as_props_khr_t;

typedef struct dijun_vk_desc_buf_props_ext {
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
} dijun_vk_desc_buf_props_ext_t;

static void fb_strip_rtuv2_features_pnext(void *pnext) {
    vk_struct_hdr_t *cur = (vk_struct_hdr_t *)pnext;
    for (int step = 0; cur && step < (int)MAX_PATCH_PNEXT; ++step) {
        if (cur->sType == DIJUN_VK_STYPE_PD_ACCEL_STRUCT_FEATURES_KHR) {
            dijun_vk_as_features_khr_t *f = (dijun_vk_as_features_khr_t *)cur;
            f->accelerationStructure = 0U;
            f->accelerationStructureCaptureReplay = 0U;
            f->accelerationStructureIndirectBuild = 0U;
            f->accelerationStructureHostCommands = 0U;
            f->descriptorBindingAccelerationStructureUpdateAfterBind = 0U;
        } else if (cur->sType == DIJUN_VK_STYPE_PD_RAY_QUERY_FEATURES_KHR) {
            dijun_vk_rq_features_khr_t *f = (dijun_vk_rq_features_khr_t *)cur;
            f->rayQuery = 0U;
        }
        cur = (vk_struct_hdr_t *)cur->pNext;
    }
}

static void fb_strip_rtuv2_props_pnext(void *pnext) {
    vk_struct_hdr_t *cur = (vk_struct_hdr_t *)pnext;
    for (int step = 0; cur && step < (int)MAX_PATCH_PNEXT; ++step) {
        if (cur->sType == DIJUN_VK_STYPE_PD_ACCEL_STRUCT_PROPS_KHR) {
            dijun_vk_as_props_khr_t *p = (dijun_vk_as_props_khr_t *)cur;
            p->maxGeometryCount = 0ULL;
            p->maxInstanceCount = 0ULL;
            p->maxPrimitiveCount = 0ULL;
            p->maxPerStageDescriptorAccelerationStructures = 0U;
            p->maxPerStageDescriptorUpdateAfterBindAccelerationStructures = 0U;
            p->maxDescriptorSetAccelerationStructures = 0U;
            p->maxDescriptorSetUpdateAfterBindAccelerationStructures = 0U;
            p->minAccelerationStructureScratchOffsetAlignment = 0U;
        } else if (cur->sType == DIJUN_VK_STYPE_PD_DESC_BUF_PROPS_EXT) {
            dijun_vk_desc_buf_props_ext_t *p = (dijun_vk_desc_buf_props_ext_t *)cur;
            p->accelerationStructureCaptureReplayDescriptorDataSize = 0U;
            p->accelerationStructureDescriptorSize = 0U;
        }
        cur = (vk_struct_hdr_t *)cur->pNext;
    }
}

static void fb_physdev_feats2_common(VkPhysicalDevice pd, void *pFeats, int prefer_khr) {
    void (*fn_core)(VkPhysicalDevice, void *) =
        __atomic_load_n(&g_fb_raw_get_pd_feats2, __ATOMIC_ACQUIRE);
    void (*fn_khr)(VkPhysicalDevice, void *) =
        __atomic_load_n(&g_fb_raw_get_pd_feats2_khr, __ATOMIC_ACQUIRE);
    void (*fn)(VkPhysicalDevice, void *) =
        prefer_khr ? (fn_khr ? fn_khr : fn_core) : (fn_core ? fn_core : fn_khr);
    if (!fn || !pFeats) return;
    fn(pd, pFeats);
    dijun_panvk_caps_policy_t pol;
    dijun_panvk_eval_caps_policy(&pol);
    if (pol.rtuv2_mode == DIJUN_PANVK_RTUV2_DENY) {
        vk_struct_hdr_t *hdr = (vk_struct_hdr_t *)pFeats;
        fb_strip_rtuv2_features_pnext(hdr->pNext);
    }
}

static void fb_wrapped_GetPhysicalDeviceFeatures2(VkPhysicalDevice pd, void *pFeats) {
    fb_physdev_feats2_common(pd, pFeats, 0);
}

static void fb_wrapped_GetPhysicalDeviceFeatures2KHR(VkPhysicalDevice pd, void *pFeats) {
    fb_physdev_feats2_common(pd, pFeats, 1);
}

static void fb_physdev_props2_common(VkPhysicalDevice pd, void *pProps, int prefer_khr) {
    void (*fn_core)(VkPhysicalDevice, void *) =
        __atomic_load_n(&g_fb_raw_get_pd_props2, __ATOMIC_ACQUIRE);
    void (*fn_khr)(VkPhysicalDevice, void *) =
        __atomic_load_n(&g_fb_raw_get_pd_props2_khr, __ATOMIC_ACQUIRE);
    void (*fn)(VkPhysicalDevice, void *) =
        prefer_khr ? (fn_khr ? fn_khr : fn_core) : (fn_core ? fn_core : fn_khr);
    if (!fn || !pProps) return;
    fn(pd, pProps);
    dijun_panvk_caps_policy_t pol;
    dijun_panvk_eval_caps_policy(&pol);
    if (pol.rtuv2_mode == DIJUN_PANVK_RTUV2_DENY) {
        vk_struct_hdr_t *hdr = (vk_struct_hdr_t *)pProps;
        fb_strip_rtuv2_props_pnext(hdr->pNext);
    }
}

static void fb_wrapped_GetPhysicalDeviceProperties2(VkPhysicalDevice pd, void *pProps) {
    fb_physdev_props2_common(pd, pProps, 0);
}

static void fb_wrapped_GetPhysicalDeviceProperties2KHR(VkPhysicalDevice pd, void *pProps) {
    fb_physdev_props2_common(pd, pProps, 1);
}

static VkResult fb_wrapped_EnumerateDeviceExtensionProperties(VkPhysicalDevice pd,
                                                              const char *layer,
                                                              uint32_t *count,
                                                              vk_ext_prop_t *props) {
    VkResult (*fn)(VkPhysicalDevice, const char *, uint32_t *, vk_ext_prop_t *) =
        __atomic_load_n(&g_fb_raw_enum_dev_ext, __ATOMIC_ACQUIRE);
    if (!fn || !count) return VK_ERROR_INITIALIZATION_FAILED;

    dijun_panvk_caps_policy_t pol;
    dijun_panvk_eval_caps_policy(&pol);
    if (pol.rtuv2_mode == DIJUN_PANVK_RTUV2_PASSTHROUGH) {
        return fn(pd, layer, count, props);
    }

    /* RTUv2 DENY mode: filter out RTUv2 extensions from real PanVK report
     * without fabricating any extension. */
    uint32_t raw_count = 0U;
    VkResult rc = fn(pd, layer, &raw_count, NULL);
    if (rc != VK_SUCCESS) return rc;
    if (raw_count == 0U) {
        *count = 0U;
        return VK_SUCCESS;
    }
    vk_ext_prop_t *tmp = (vk_ext_prop_t *)calloc(raw_count, sizeof(vk_ext_prop_t));
    if (!tmp) return VK_ERROR_OUT_OF_HOST_MEMORY;
    rc = fn(pd, layer, &raw_count, tmp);
    if (rc != VK_SUCCESS && rc != VK_INCOMPLETE) {
        free(tmp);
        return rc;
    }

    uint32_t filtered_total = 0U;
    for (uint32_t i = 0U; i < raw_count; ++i) {
        if (!dijun_panvk_is_rtuv2_extension_name(tmp[i].extensionName)) {
            filtered_total++;
        }
    }
    if (!props) {
        *count = filtered_total;
        free(tmp);
        return VK_SUCCESS;
    }

    const uint32_t cap = *count;
    uint32_t written = 0U;
    for (uint32_t i = 0U; i < raw_count && written < cap; ++i) {
        if (!dijun_panvk_is_rtuv2_extension_name(tmp[i].extensionName)) {
            props[written++] = tmp[i];
        }
    }
    free(tmp);
    *count = written;
    return (written < filtered_total) ? VK_INCOMPLETE : VK_SUCCESS;
}

typedef int (*dijun_vk_hilog_print_fn)(int type, int level, unsigned int domain,
                                       const char *tag, const char *fmt, ...);
static pthread_mutex_t g_fb_hilog_mu = PTHREAD_MUTEX_INITIALIZER;
static dijun_vk_hilog_print_fn g_fb_hilog_fn = NULL;
__attribute__((unused)) static void *g_fb_hilog_hdl = NULL;

static dijun_vk_hilog_print_fn fb_resolve_hilog_locked(void) {
    void *sym = dlsym(RTLD_DEFAULT, "HiLogPrint");
    if (!sym) sym = dlsym(RTLD_DEFAULT, "OH_LOG_Print");
    if (!sym) {
        static const char *const kLibs[2][2] = {
            { "libhilog.so", "HiLogPrint" },
            { "libhilog_ndk.z.so", "OH_LOG_Print" },
        };
        for (size_t i = 0U; i < 2U && !sym; ++i) {
            void *h = dlopen(kLibs[i][0], RTLD_LAZY | RTLD_NOLOAD);
            if (!h) continue;
            sym = dlsym(h, kLibs[i][1]);
            if (sym) {
                /* Keep handle resident while resolved fn pointer stays cached */
                g_fb_hilog_hdl = h;
            } else {
                dlclose(h);
            }
        }
    }
    dijun_vk_hilog_print_fn resolved = NULL;
    if (sym) {
        memcpy(&resolved, &sym, sizeof(sym));
        __atomic_store_n(&g_fb_hilog_fn, resolved, __ATOMIC_RELEASE);
    }
    return resolved;
}

static void fb_hilog_emit_error(const char *msg) {
    if (!msg || !msg[0]) return;
    int saved_errno = errno;
    dijun_vk_hilog_print_fn fn = __atomic_load_n(&g_fb_hilog_fn, __ATOMIC_ACQUIRE);
    if (!fn) {
        pthread_mutex_lock(&g_fb_hilog_mu);
        fn = __atomic_load_n(&g_fb_hilog_fn, __ATOMIC_RELAXED);
        if (!fn) fn = fb_resolve_hilog_locked();
        pthread_mutex_unlock(&g_fb_hilog_mu);
    }
    if (fn) {
        /* LOG_CORE = 3, LOG_ERROR = 6 (OHOS hilog/log.h); HiLogPrint/OH_LOG_Print share C ABI */
        (void)fn(3, 6, 0xD002516u, "DIJUN_GPU_VK", "%{public}s", msg);
    }
    errno = saved_errno;
}

static void fb_read_proc_name_safe(char *out, size_t cap) {
    if (!out || cap == 0U) return;
    int saved_errno = errno;
    snprintf(out, cap, "unknown");
    int fd = open("/proc/self/cmdline", O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd >= 0) {
        char buf[192];
        ssize_t n = read(fd, buf, sizeof(buf) - 1U);
        close(fd);
        if (n > 0) {
            buf[n] = '\0';
            if (buf[0] != '\0') {
                const char *base = strrchr(buf, '/');
                if (base && base[1] != '\0') {
                    snprintf(out, cap, "%s", base + 1);
                    errno = saved_errno;
                    return;
                }
                if (!base) {
                    snprintf(out, cap, "%s", buf);
                    errno = saved_errno;
                    return;
                }
            }
        }
    }
    fd = open("/proc/self/comm", O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd >= 0) {
        char buf[96];
        ssize_t n = read(fd, buf, sizeof(buf) - 1U);
        close(fd);
        if (n > 0) {
            buf[n] = '\0';
            while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r' ||
                             buf[n - 1] == ' ' || buf[n - 1] == '\t')) {
                buf[--n] = '\0';
            }
            if (buf[0] != '\0') {
                snprintf(out, cap, "%s", buf);
            }
        }
    }
    errno = saved_errno;
}

static const char *fb_engine_mode_name(void) {
    if (g_vk_dec.proc_name[0] != '\0') {
        switch (g_vk_dec.selected_engine) {
        case DIJUN_ENGINE_MALI_HYBRIS:    return "mali_hybris";
        case DIJUN_ENGINE_PANVK_FALLBACK: return "panvk_kbase";
        case DIJUN_ENGINE_ANGLE_PANVK:    return "angle_panvk";
        default:                          return "auto";
        }
    }
    return "panvk_fallback";
}

static void fb_log_create_device_failure(VkResult rc, const vk_device_create_info_t *ci) {
    int saved_errno = errno;
    char proc[96];
    if (g_vk_dec.proc_name[0] != '\0') {
        snprintf(proc, sizeof(proc), "%s", g_vk_dec.proc_name);
    } else {
        fb_read_proc_name_safe(proc, sizeof(proc));
    }

    uint32_t ext_cnt = ci ? ci->enabledExtensionCount : 0U;
    char exts[320];
    size_t pos = 0U;
    exts[0] = '\0';
    if (!ci) {
        snprintf(exts, sizeof(exts), "(ci=null)");
    } else if (ext_cnt == 0U) {
        snprintf(exts, sizeof(exts), "(none)");
    } else if (!ci->ppEnabledExtensionNames) {
        snprintf(exts, sizeof(exts), "(null_ptrs)");
    } else {
        const uint32_t max_show = 8U;
        uint32_t shown = (ext_cnt < max_show) ? ext_cnt : max_show;
        for (uint32_t i = 0U; i < shown && pos + 2U < sizeof(exts); ++i) {
            const char *en = ci->ppEnabledExtensionNames[i];
            int w = snprintf(exts + pos, sizeof(exts) - pos, "%s%.64s",
                             (i > 0U) ? "," : "", en ? en : "<null>");
            if (w <= 0) break;
            if ((size_t)w >= sizeof(exts) - pos) {
                pos = sizeof(exts) - 1U;
                break;
            }
            pos += (size_t)w;
        }
        if (ext_cnt > shown && pos + 2U < sizeof(exts)) {
            (void)snprintf(exts + pos, sizeof(exts) - pos, ",+(%u)",
                           (unsigned)(ext_cnt - shown));
        }
    }

    char msg[512];
    (void)snprintf(msg, sizeof(msg),
                   "fb_wrapped_CreateDevice failed rc=%d proc=%s engine=%s ext_cnt=%u exts=[%s]",
                   (int)rc, proc, fb_engine_mode_name(), (unsigned)ext_cnt, exts);
    VK_HYB_TRACE("VK_FB_CDEV", (int32_t)rc, "%s", msg);
    fb_hilog_emit_error(msg);
    errno = saved_errno;
}

static VkResult fb_wrapped_CreateDevice(VkPhysicalDevice pd,
                                        const vk_device_create_info_t *ci,
                                        const void *alloc,
                                        VkDevice *out_dev) {
    VkResult (*fn)(VkPhysicalDevice, const vk_device_create_info_t *, const void *, VkDevice *) =
        __atomic_load_n(&g_fb_raw_create_dev, __ATOMIC_ACQUIRE);
    if (!fn) return VK_ERROR_INITIALIZATION_FAILED;

    dijun_panvk_caps_policy_t pol;
    dijun_panvk_eval_caps_policy(&pol);
    if (pol.rtuv2_mode == DIJUN_PANVK_RTUV2_DENY && ci && ci->ppEnabledExtensionNames) {
        for (uint32_t i = 0U; i < ci->enabledExtensionCount; ++i) {
            const char *en = ci->ppEnabledExtensionNames[i];
            if (dijun_panvk_is_rtuv2_extension_name(en)) {
                VK_HYB_TRACE("VK_FB_RTU", -1,
                             "Fail-Closed: RTUv2 extension denied by policy: %s", en);
                return VK_ERROR_EXTENSION_NOT_PRESENT;
            }
        }
    }
    VkResult rc = fn(pd, ci, alloc, out_dev);
    if (rc != VK_SUCCESS) {
        fb_log_create_device_failure(rc, ci);
    }
    return rc;
}

static VkResult fb_wrapped_CreateSurfaceOHOS(VkInstance inst, const vk_ohos_surf_ci_t *ci,
                                             const void *alloc, uint64_t *out_surf) {
    if (ci && ci->window) {
        panvk_vk_force_linear_window_usage(ci->window);
    }
    VkResult (*fn)(VkInstance, const vk_ohos_surf_ci_t *, const void *, uint64_t *) =
        __atomic_load_n(&g_fb_raw_create_surf_ohos, __ATOMIC_ACQUIRE);
    if (!fn && g_fb_gipa) {
        PFN_vkVoidFunction raw = g_fb_gipa(inst, "vkCreateSurfaceOHOS");
        if (!raw) raw = g_fb_gipa(inst, "vkCreateSurfaceOpenHarmony");
        fn = (VkResult (*)(VkInstance, const vk_ohos_surf_ci_t *, const void *, uint64_t *))raw;
    }
    return fn ? fn(inst, ci, alloc, out_surf) : VK_ERROR_EXTENSION_NOT_PRESENT;
}

static VkResult fb_wrapped_GetSwapchainGrallocUsageOHOS(VkDevice dev, int32_t fmt,
                                                        VkFlags img_usage, uint64_t *ohos_usage) {
    VkResult (*fn)(VkDevice, int32_t, VkFlags, uint64_t *) =
        __atomic_load_n(&g_fb_raw_swapchain_usage_ohos, __ATOMIC_ACQUIRE);
    if (!fn) return VK_ERROR_EXTENSION_NOT_PRESENT;
    VkResult rc = fn(dev, fmt, img_usage, ohos_usage);
    if (rc == VK_SUCCESS && ohos_usage && !dijun_panvk_allow_afbc_enabled()) {
        *ohos_usage |= DIJUN_HBM_USE_CPU_READ;
    }
    return rc;
}

static PFN_vkVoidFunction fb_wrapped_GetDeviceProcAddr(VkDevice dev, const char *pName) {
    if (!pName) return NULL;
    PFN_vkVoidFunction (*gdpa)(VkDevice, const char *) =
        __atomic_load_n(&g_fb_raw_gdpa, __ATOMIC_ACQUIRE);
    if (!gdpa) return NULL;
    if (strcmp(pName, "vkGetDeviceProcAddr") == 0) {
        return (PFN_vkVoidFunction)fb_wrapped_GetDeviceProcAddr;
    }
    if (is_huawei_vendor_vk_name(pName)) {
        return resolve_class_a_huawei_proc(pName);
    }
    if (dijun_panvk_is_rtuv2_proc_name(pName)) {
        dijun_panvk_caps_policy_t pol;
        dijun_panvk_eval_caps_policy(&pol);
        if (pol.rtuv2_mode == DIJUN_PANVK_RTUV2_DENY) {
            return NULL;
        }
        return gdpa(dev, pName);
    }
    if (strcmp(pName, "vkGetSwapchainGrallocUsageOHOS") == 0 ||
        strcmp(pName, "vkGetSwapchainGrallocUsageOpenHarmony") == 0) {
        const char *alt = (strcmp(pName, "vkGetSwapchainGrallocUsageOHOS") == 0)
            ? "vkGetSwapchainGrallocUsageOpenHarmony"
            : "vkGetSwapchainGrallocUsageOHOS";
        PFN_vkVoidFunction raw_u = gdpa(dev, pName);
        if (!raw_u) raw_u = gdpa(dev, alt);
        if (!raw_u) return NULL;
        __atomic_store_n(&g_fb_raw_swapchain_usage_ohos,
                         (VkResult (*)(VkDevice, int32_t, VkFlags, uint64_t *))raw_u,
                         __ATOMIC_RELEASE);
        return (PFN_vkVoidFunction)fb_wrapped_GetSwapchainGrallocUsageOHOS;
    }
    return gdpa(dev, pName);
}

static PFN_vkVoidFunction fb_resolve_shared_pd_proc(
    VkInstance instance, const char *pName,
    PFN_vkVoidFunction (*resolver)(VkInstance, const char *)) {
    if (!resolver || !pName) return NULL;
    if (strcmp(pName, "vkEnumerateDeviceExtensionProperties") == 0) {
        PFN_vkVoidFunction raw_enum = resolver(instance, pName);
        if (!raw_enum) return NULL;
        __atomic_store_n(
            &g_fb_raw_enum_dev_ext,
            (VkResult (*)(VkPhysicalDevice, const char *, uint32_t *, vk_ext_prop_t *))raw_enum,
            __ATOMIC_RELEASE);
        return (PFN_vkVoidFunction)fb_wrapped_EnumerateDeviceExtensionProperties;
    }
    if (strcmp(pName, "vkCreateDevice") == 0) {
        PFN_vkVoidFunction raw_cd = resolver(instance, pName);
        if (!raw_cd) return NULL;
        __atomic_store_n(
            &g_fb_raw_create_dev,
            (VkResult (*)(VkPhysicalDevice, const vk_device_create_info_t *, const void *, VkDevice *))raw_cd,
            __ATOMIC_RELEASE);
        return (PFN_vkVoidFunction)fb_wrapped_CreateDevice;
    }
    if (strcmp(pName, "vkGetPhysicalDeviceFeatures2") == 0) {
        PFN_vkVoidFunction raw_f2 = resolver(instance, pName);
        if (!raw_f2) return NULL;
        __atomic_store_n(&g_fb_raw_get_pd_feats2,
                         (void (*)(VkPhysicalDevice, void *))raw_f2,
                         __ATOMIC_RELEASE);
        return (PFN_vkVoidFunction)fb_wrapped_GetPhysicalDeviceFeatures2;
    }
    if (strcmp(pName, "vkGetPhysicalDeviceFeatures2KHR") == 0) {
        PFN_vkVoidFunction raw_f2k = resolver(instance, pName);
        if (!raw_f2k) return NULL;
        __atomic_store_n(&g_fb_raw_get_pd_feats2_khr,
                         (void (*)(VkPhysicalDevice, void *))raw_f2k,
                         __ATOMIC_RELEASE);
        return (PFN_vkVoidFunction)fb_wrapped_GetPhysicalDeviceFeatures2KHR;
    }
    if (strcmp(pName, "vkGetPhysicalDeviceProperties2") == 0) {
        PFN_vkVoidFunction raw_p2 = resolver(instance, pName);
        if (!raw_p2) return NULL;
        __atomic_store_n(&g_fb_raw_get_pd_props2,
                         (void (*)(VkPhysicalDevice, void *))raw_p2,
                         __ATOMIC_RELEASE);
        return (PFN_vkVoidFunction)fb_wrapped_GetPhysicalDeviceProperties2;
    }
    if (strcmp(pName, "vkGetPhysicalDeviceProperties2KHR") == 0) {
        PFN_vkVoidFunction raw_p2k = resolver(instance, pName);
        if (!raw_p2k) return NULL;
        __atomic_store_n(&g_fb_raw_get_pd_props2_khr,
                         (void (*)(VkPhysicalDevice, void *))raw_p2k,
                         __ATOMIC_RELEASE);
        return (PFN_vkVoidFunction)fb_wrapped_GetPhysicalDeviceProperties2KHR;
    }
    return NULL;
}

DIJUN_VK_ICD_EXPORT PFN_vkVoidFunction vk_icdGetInstanceProcAddr(VkInstance instance, const char *pName) {
    ensure_vk_init();
    if (!pName) return NULL;
    if (!g_vk_use_mali) {
        if (!g_fb_gipa) return NULL;
        if (strcmp(pName, "vkGetInstanceProcAddr") == 0) {
            return (PFN_vkVoidFunction)vk_icdGetInstanceProcAddr;
        }
        if (strcmp(pName, "vkCreateSurfaceOHOS") == 0 ||
            strcmp(pName, "vkCreateSurfaceOpenHarmony") == 0) {
            const char *alt = (strcmp(pName, "vkCreateSurfaceOHOS") == 0)
                ? "vkCreateSurfaceOpenHarmony"
                : "vkCreateSurfaceOHOS";
            PFN_vkVoidFunction raw_cs = g_fb_gipa(instance, pName);
            if (!raw_cs) raw_cs = g_fb_gipa(instance, alt);
            if (!raw_cs) return NULL;
            __atomic_store_n(&g_fb_raw_create_surf_ohos,
                             (VkResult (*)(VkInstance, const vk_ohos_surf_ci_t *, const void *, uint64_t *))raw_cs,
                             __ATOMIC_RELEASE);
            return (PFN_vkVoidFunction)fb_wrapped_CreateSurfaceOHOS;
        }
        if (strcmp(pName, "vkGetSwapchainGrallocUsageOHOS") == 0 ||
            strcmp(pName, "vkGetSwapchainGrallocUsageOpenHarmony") == 0) {
            const char *alt = (strcmp(pName, "vkGetSwapchainGrallocUsageOHOS") == 0)
                ? "vkGetSwapchainGrallocUsageOpenHarmony"
                : "vkGetSwapchainGrallocUsageOHOS";
            PFN_vkVoidFunction raw_u = g_fb_gipa(instance, pName);
            if (!raw_u) raw_u = g_fb_gipa(instance, alt);
            if (!raw_u) return NULL;
            __atomic_store_n(&g_fb_raw_swapchain_usage_ohos,
                             (VkResult (*)(VkDevice, int32_t, VkFlags, uint64_t *))raw_u,
                             __ATOMIC_RELEASE);
            return (PFN_vkVoidFunction)fb_wrapped_GetSwapchainGrallocUsageOHOS;
        }
        if (strcmp(pName, "vkGetDeviceProcAddr") == 0) {
            PFN_vkVoidFunction raw_gdpa = g_fb_gipa(instance, pName);
            if (!raw_gdpa) return NULL;
            __atomic_store_n(&g_fb_raw_gdpa,
                             (PFN_vkVoidFunction (*)(VkDevice, const char *))raw_gdpa,
                             __ATOMIC_RELEASE);
            return (PFN_vkVoidFunction)fb_wrapped_GetDeviceProcAddr;
        }
        PFN_vkVoidFunction wrapped_pd = fb_resolve_shared_pd_proc(instance, pName, g_fb_gipa);
        if (wrapped_pd) return wrapped_pd;
        if (is_huawei_vendor_vk_name(pName)) {
            return resolve_class_a_huawei_proc(pName);
        }
        if (dijun_panvk_is_rtuv2_proc_name(pName)) {
            dijun_panvk_caps_policy_t pol;
            dijun_panvk_eval_caps_policy(&pol);
            if (pol.rtuv2_mode == DIJUN_PANVK_RTUV2_DENY) {
                return NULL;
            }
            return g_fb_gipa(instance, pName);
        }
        return g_fb_gipa(instance, pName);
    }
    if (strcmp(pName, "vkGetInstanceProcAddr") == 0) {
        return (PFN_vkVoidFunction)vk_icdGetInstanceProcAddr;
    }
    if (strcmp(pName, "vkEnumerateDeviceExtensionProperties") == 0) {
        if (!g_vk_test_mock_mode) {
            VkResult (*fn)(VkPhysicalDevice, const char *, uint32_t *, vk_ext_prop_t *) =
                (VkResult (*)(VkPhysicalDevice, const char *, uint32_t *, vk_ext_prop_t *))
                mali_gipa_wrapped(instance, "vkEnumerateDeviceExtensionProperties");
            __atomic_store_n(&g_raw_EnumDevExt, fn, __ATOMIC_RELEASE);
        }
        return (PFN_vkVoidFunction)wrapped_EnumerateDeviceExtensionProperties;
    }
    if (strcmp(pName, "vkCreateDevice") == 0) {
        if (!g_vk_test_mock_mode) {
            VkResult (*fn_cd)(VkPhysicalDevice, const vk_device_create_info_t *, const void *, VkDevice *) =
                (VkResult (*)(VkPhysicalDevice, const vk_device_create_info_t *, const void *, VkDevice *))
                mali_gipa_wrapped(instance, "vkCreateDevice");
            PFN_vkVoidFunction (*fn_gdpa)(VkDevice, const char *) =
                (PFN_vkVoidFunction (*)(VkDevice, const char *))
                mali_gipa_wrapped(instance, "vkGetDeviceProcAddr");
            __atomic_store_n(&g_raw_CreateDevice, fn_cd, __ATOMIC_RELEASE);
            __atomic_store_n(&g_raw_GetDeviceProcAddr, fn_gdpa, __ATOMIC_RELEASE);
        }
        return (PFN_vkVoidFunction)wrapped_CreateDevice;
    }
    if (strcmp(pName, "vkGetDeviceProcAddr") == 0) {
        if (!g_vk_test_mock_mode) {
            PFN_vkVoidFunction (*fn_gdpa)(VkDevice, const char *) =
                (PFN_vkVoidFunction (*)(VkDevice, const char *))
                mali_gipa_wrapped(instance, "vkGetDeviceProcAddr");
            __atomic_store_n(&g_raw_GetDeviceProcAddr, fn_gdpa, __ATOMIC_RELEASE);
        }
        return (PFN_vkVoidFunction)wrapped_GetDeviceProcAddr;
    }
    if (strcmp(pName, "vkDestroyDevice") == 0) return (PFN_vkVoidFunction)wrapped_DestroyDevice;
    if (strcmp(pName, "vkGetDeviceQueue") == 0) return (PFN_vkVoidFunction)wrapped_GetDeviceQueue;
    if (strcmp(pName, "vkGetDeviceQueue2") == 0) return (PFN_vkVoidFunction)wrapped_GetDeviceQueue2;
    if (strcmp(pName, "vkCreateImage") == 0) return (PFN_vkVoidFunction)wrapped_CreateImage;
    if (strcmp(pName, "vkDestroyImage") == 0) return (PFN_vkVoidFunction)wrapped_DestroyImage;
    if (strcmp(pName, "vkAllocateMemory") == 0) return (PFN_vkVoidFunction)wrapped_AllocateMemory;
    if (strcmp(pName, "vkFreeMemory") == 0) return (PFN_vkVoidFunction)wrapped_FreeMemory;
    if (strcmp(pName, "vkCreateSamplerYcbcrConversion") == 0) {
        return (PFN_vkVoidFunction)wrapped_CreateSamplerYcbcrConversion;
    }
    if (strcmp(pName, "vkCreateSamplerYcbcrConversionKHR") == 0) {
        return (PFN_vkVoidFunction)wrapped_CreateSamplerYcbcrConversionKHR;
    }
    if (strcmp(pName, "vkDestroySamplerYcbcrConversion") == 0) {
        return (PFN_vkVoidFunction)wrapped_DestroySamplerYcbcrConversion;
    }
    if (strcmp(pName, "vkDestroySamplerYcbcrConversionKHR") == 0) {
        return (PFN_vkVoidFunction)wrapped_DestroySamplerYcbcrConversionKHR;
    }
    if (strcmp(pName, "vkCreateSemaphore") == 0) return (PFN_vkVoidFunction)wrapped_CreateSemaphore;
    if (strcmp(pName, "vkDestroySemaphore") == 0) return (PFN_vkVoidFunction)wrapped_DestroySemaphore;
    if (strcmp(pName, "vkQueueSubmit") == 0) return (PFN_vkVoidFunction)wrapped_QueueSubmit;
    if (strcmp(pName, "vkQueueSubmit2") == 0) return (PFN_vkVoidFunction)wrapped_QueueSubmit2;
    if (strcmp(pName, "vkQueueSubmit2KHR") == 0) return (PFN_vkVoidFunction)wrapped_QueueSubmit2KHR;
    if (strcmp(pName, "vkGetSemaphoreFdKHR") == 0) return (PFN_vkVoidFunction)wrapped_GetSemaphoreFdKHR;
    if (strcmp(pName, "vkImportSemaphoreFdKHR") == 0) return (PFN_vkVoidFunction)wrapped_ImportSemaphoreFdKHR;
    if (strcmp(pName, "vkImportFenceFdKHR") == 0) return (PFN_vkVoidFunction)wrapped_ImportFenceFdKHR;
    if (strcmp(pName, "vkGetSwapchainGrallocUsageOHOS") == 0 ||
        strcmp(pName, "vkGetSwapchainGrallocUsageOpenHarmony") == 0) {
        return (PFN_vkVoidFunction)wrapped_GetSwapchainGrallocUsageOHOS;
    }
    if (strcmp(pName, "vkGetSwapchainGrallocUsage2ANDROID") == 0) {
        return (PFN_vkVoidFunction)wrapped_GetSwapchainGrallocUsage2ANDROID;
    }
    if (strcmp(pName, "vkGetSwapchainGrallocUsageANDROID") == 0) {
        return (PFN_vkVoidFunction)wrapped_GetSwapchainGrallocUsageANDROID;
    }
    if (strcmp(pName, "vkAcquireImageOHOS") == 0 ||
        strcmp(pName, "vkAcquireImageANDROID") == 0) {
        return (PFN_vkVoidFunction)wrapped_AcquireImageOHOS;
    }
    if (strcmp(pName, "vkSetNativeFenceFdOpenHarmony") == 0) {
        return (PFN_vkVoidFunction)wrapped_SetNativeFenceFdOpenHarmony;
    }
    if (strcmp(pName, "vkQueueSignalReleaseImageOHOS") == 0 ||
        strcmp(pName, "vkQueueSignalReleaseImageANDROID") == 0 ||
        strcmp(pName, "vkGetNativeFenceFdOpenHarmony") == 0) {
        return (PFN_vkVoidFunction)wrapped_QueueSignalReleaseImageOHOS;
    }
    if (strcmp(pName, "vkGetNativeBufferPropertiesOHOS") == 0) {
        return (PFN_vkVoidFunction)wrapped_GetNativeBufferPropertiesOHOS;
    }
    if (strcmp(pName, "vkGetMemoryNativeBufferOHOS") == 0) {
        return (PFN_vkVoidFunction)wrapped_GetMemoryNativeBufferOHOS;
    }
    if (is_huawei_vendor_vk_name(pName)) {
        return resolve_class_a_huawei_proc(pName);
    }
    PFN_vkVoidFunction pd_fn = resolve_shared_physdev_proc(instance, pName);
    if (pd_fn) return pd_fn;
    return mali_gipa_wrapped(instance, pName);
}

DIJUN_VK_ICD_EXPORT PFN_vkVoidFunction vk_icdGetPhysicalDeviceProcAddr(VkInstance instance, const char *pName) {
    ensure_vk_init();
    if (!pName) return NULL;
    if (!g_vk_use_mali) {
        if (!g_fb_gppa) return NULL;
        PFN_vkVoidFunction wrapped_pd = fb_resolve_shared_pd_proc(instance, pName, g_fb_gppa);
        if (wrapped_pd) return wrapped_pd;
        if (is_huawei_vendor_vk_name(pName)) {
            return resolve_class_a_huawei_proc(pName);
        }
        if (dijun_panvk_is_rtuv2_proc_name(pName)) {
            dijun_panvk_caps_policy_t pol;
            dijun_panvk_eval_caps_policy(&pol);
            if (pol.rtuv2_mode == DIJUN_PANVK_RTUV2_DENY) {
                return NULL;
            }
            return g_fb_gppa(instance, pName);
        }
        return g_fb_gppa(instance, pName);
    }
    PFN_vkVoidFunction pd_fn = resolve_shared_physdev_proc(instance, pName);
    if (pd_fn) return pd_fn;
    return mali_gipa_wrapped(instance, pName);
}

#if !defined(DIJUN_PRODUCTION_BUILD) && !defined(DIJUN_LAZY_HYBRIS_DLOPEN)
/* Host unit-test hooks exercising real pNext translation & multi-VkDevice ICD tables */
void dijun_vk_test_bind_mock_backend(
    VkResult (*mock_create_dev)(VkPhysicalDevice, const void *, const void *, VkDevice *),
    PFN_vkVoidFunction (*mock_gdpa)(VkDevice, const char *)) {
    pthread_rwlock_wrlock(&g_dev_rwlock);
    memset(g_devs, 0, sizeof(g_devs));
    memset(g_queues, 0, sizeof(g_queues));
    pthread_rwlock_unlock(&g_dev_rwlock);

    g_vk_test_mock_mode = (mock_create_dev != NULL && mock_gdpa != NULL) ? 1 : 0;
    g_vk_use_mali = g_vk_test_mock_mode;
    __atomic_store_n(&g_raw_CreateDevice,
                     (VkResult (*)(VkPhysicalDevice, const vk_device_create_info_t *, const void *, VkDevice *))mock_create_dev,
                     __ATOMIC_RELEASE);
    __atomic_store_n(&g_raw_GetDeviceProcAddr, mock_gdpa, __ATOMIC_RELEASE);
    if (!mock_create_dev && !mock_gdpa) {
        __atomic_store_n(&g_raw_GetPhysDevProps2, NULL, __ATOMIC_RELEASE);
        __atomic_store_n(&g_raw_GetPhysDevProps2KHR, NULL, __ATOMIC_RELEASE);
        __atomic_store_n(&g_raw_GetPhysDevImgFmtProps2, NULL, __ATOMIC_RELEASE);
        __atomic_store_n(&g_raw_GetPhysDevImgFmtProps2KHR, NULL, __ATOMIC_RELEASE);
        g_mali_create_inst = NULL;
        g_mali_gipa = NULL;
        __atomic_store_n(&g_raw_DestroyInstance, NULL, __ATOMIC_RELEASE);
        __atomic_store_n(&g_raw_CreateDebugUtilsMessengerEXT, NULL, __ATOMIC_RELEASE);
        __atomic_store_n(&g_raw_DestroyDebugUtilsMessengerEXT, NULL, __ATOMIC_RELEASE);
        __atomic_store_n(&g_raw_CreateDebugReportCallbackEXT, NULL, __ATOMIC_RELEASE);
        __atomic_store_n(&g_raw_DestroyDebugReportCallbackEXT, NULL, __ATOMIC_RELEASE);
        __atomic_store_n(&g_vk_test_wrap_host_override, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&g_vk_test_wrap_host_hook, NULL, __ATOMIC_RELEASE);
    }
}

void dijun_vk_test_bind_instance_and_debug_mock(
    VkResult (*mock_create_inst)(const void *, const void *, void **),
    PFN_vkVoidFunction (*mock_gipa)(void *, const char *),
    int override_wrap_host,
    void *(*wrap_host_hook)(void *)) {
    g_mali_create_inst = mock_create_inst;
    g_mali_gipa = mock_gipa;
    __atomic_store_n(&g_raw_DestroyInstance, NULL, __ATOMIC_RELEASE);
    __atomic_store_n(&g_raw_CreateDebugUtilsMessengerEXT, NULL, __ATOMIC_RELEASE);
    __atomic_store_n(&g_raw_DestroyDebugUtilsMessengerEXT, NULL, __ATOMIC_RELEASE);
    __atomic_store_n(&g_raw_CreateDebugReportCallbackEXT, NULL, __ATOMIC_RELEASE);
    __atomic_store_n(&g_raw_DestroyDebugReportCallbackEXT, NULL, __ATOMIC_RELEASE);
    __atomic_store_n(&g_vk_test_wrap_host_hook, wrap_host_hook, __ATOMIC_RELEASE);
    __atomic_store_n(&g_vk_test_wrap_host_override, override_wrap_host ? 1 : 0, __ATOMIC_RELEASE);
    if (mock_create_inst || mock_gipa) {
        g_vk_test_mock_mode = 1;
        g_vk_use_mali = 1;
    }
}

void dijun_vk_test_bind_mock_physdev_fns(
    void (*mock_get_pd_props2)(VkPhysicalDevice, void *),
    void (*mock_get_pd_props2_khr)(VkPhysicalDevice, void *),
    VkResult (*mock_get_pd_img_fmt_props2)(VkPhysicalDevice, const void *, void *),
    VkResult (*mock_get_pd_img_fmt_props2_khr)(VkPhysicalDevice, const void *, void *)) {
    __atomic_store_n(&g_raw_GetPhysDevProps2, mock_get_pd_props2, __ATOMIC_RELEASE);
    __atomic_store_n(&g_raw_GetPhysDevProps2KHR, mock_get_pd_props2_khr, __ATOMIC_RELEASE);
    __atomic_store_n(&g_raw_GetPhysDevImgFmtProps2, mock_get_pd_img_fmt_props2, __ATOMIC_RELEASE);
    __atomic_store_n(&g_raw_GetPhysDevImgFmtProps2KHR, mock_get_pd_img_fmt_props2_khr, __ATOMIC_RELEASE);
}

const void *dijun_vk_test_translate_pnext_alloc(const void *pnext, void **out_opaque_ctx) {
    if (!out_opaque_ctx) return pnext;
    pnext_patch_ctx_t *ctx = (pnext_patch_ctx_t *)calloc(1, sizeof(pnext_patch_ctx_t));
    if (!ctx) {
        *out_opaque_ctx = NULL;
        return pnext;
    }
    *out_opaque_ctx = ctx;
    return translate_pnext_ohos_to_android(pnext, ctx);
}

void dijun_vk_test_translate_pnext_free(void *opaque_ctx) {
    if (!opaque_ctx) return;
    pnext_patch_ctx_t *ctx = (pnext_patch_ctx_t *)opaque_ctx;
    patch_ctx_sync_out_and_cleanup(ctx);
    free(ctx);
}

void dijun_vk_test_set_sync_ioctl_hook(
    int (*hook)(int fd, struct sync_file_info *out_sfi, int *out_errno)) {
    __atomic_store_n(&g_vk_test_sync_ioctl_hook, hook, __ATOMIC_RELEASE);
}

void dijun_vk_test_bind_panvk_fallback(
    PFN_vkVoidFunction (*fb_gipa)(VkInstance, const char *),
    int32_t (*nw_opt_hook)(void *window, int code, ...)) {
    g_vk_test_mock_mode = (fb_gipa != NULL) ? 1 : 0;
    g_vk_use_mali = 0;
    g_fb_gipa = fb_gipa;
    g_fb_gppa = NULL;
    __atomic_store_n(&g_vk_test_nw_opt_hook, nw_opt_hook, __ATOMIC_RELEASE);
    if (!fb_gipa) {
        __atomic_store_n(&g_fb_raw_gdpa, NULL, __ATOMIC_RELEASE);
        __atomic_store_n(&g_fb_raw_create_surf_ohos, NULL, __ATOMIC_RELEASE);
        __atomic_store_n(&g_fb_raw_swapchain_usage_ohos, NULL, __ATOMIC_RELEASE);
        __atomic_store_n(&g_fb_raw_enum_dev_ext, NULL, __ATOMIC_RELEASE);
        __atomic_store_n(&g_fb_raw_create_dev, NULL, __ATOMIC_RELEASE);
        __atomic_store_n(&g_fb_raw_get_pd_feats2, NULL, __ATOMIC_RELEASE);
        __atomic_store_n(&g_fb_raw_get_pd_feats2_khr, NULL, __ATOMIC_RELEASE);
        __atomic_store_n(&g_fb_raw_get_pd_props2, NULL, __ATOMIC_RELEASE);
        __atomic_store_n(&g_fb_raw_get_pd_props2_khr, NULL, __ATOMIC_RELEASE);
    }
}

void dijun_vk_test_bind_panvk_gppa(
    PFN_vkVoidFunction (*fb_gppa)(VkInstance, const char *)) {
    g_fb_gppa = fb_gppa;
}

int32_t dijun_vk_test_fmt_to_ohos_hint(int32_t vk_fmt) {
    return vk_fmt_to_ohos_fmt_hint(vk_fmt);
}
#endif /* !DIJUN_PRODUCTION_BUILD && !DIJUN_LAZY_HYBRIS_DLOPEN */
