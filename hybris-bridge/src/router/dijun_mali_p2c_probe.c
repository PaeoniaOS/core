/* SPDX-License-Identifier: Apache-2.0 */
#define _GNU_SOURCE
#include "dijun_bionic_abi.h"
#include "dijun_bionic_loader.h"
#include "dijun_gpu_router.h"
#include "dijun_host_shim_abi.h"
#include "dijun_mali_trace.h"
#include "dijun_ohos_wsi_bridge.h"
#include "dijun_tcb.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/dma-buf.h>
#include <linux/dma-heap.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

/* =========================================================================
 * Minimal self-contained EGL / GLES / Vulkan ABI definitions for OHOS PIE
 * ========================================================================= */
typedef unsigned int GLenum;
typedef unsigned char GLboolean;
typedef unsigned int GLbitfield;
typedef int GLint;
typedef int GLsizei;
typedef unsigned int GLuint;
typedef float GLfloat;
typedef unsigned char GLubyte;
typedef char GLchar;

typedef unsigned int EGLBoolean;
typedef unsigned int EGLenum;
typedef int32_t EGLint;
typedef intptr_t EGLAttrib;
typedef void *EGLDisplay;
typedef void *EGLConfig;
typedef void *EGLSurface;
typedef void *EGLContext;
typedef void *EGLClientBuffer;
typedef void *EGLImageKHR;
typedef void *EGLSyncKHR;
typedef void *EGLNativeDisplayType;
typedef void *EGLNativeWindowType;

#define EGL_DEFAULT_DISPLAY             ((EGLNativeDisplayType)0)
#define EGL_NO_DISPLAY                  ((EGLDisplay)0)
#define EGL_NO_CONTEXT                  ((EGLContext)0)
#define EGL_NO_SURFACE                  ((EGLSurface)0)
#define EGL_NO_IMAGE_KHR                ((EGLImageKHR)0)
#define EGL_NO_SYNC_KHR                 ((EGLSyncKHR)0)
#define EGL_FALSE                       0U
#define EGL_TRUE                        1U
#define EGL_SURFACE_TYPE                0x3033
#define EGL_PBUFFER_BIT                 0x0001
#define EGL_WINDOW_BIT                  0x0004
#define EGL_RENDERABLE_TYPE             0x3040
#define EGL_OPENGL_ES2_BIT              0x0004
#define EGL_OPENGL_ES3_BIT              0x0040
#define EGL_RED_SIZE                    0x3024
#define EGL_GREEN_SIZE                  0x3023
#define EGL_BLUE_SIZE                   0x3022
#define EGL_ALPHA_SIZE                  0x3021
#define EGL_WIDTH                       0x3057
#define EGL_HEIGHT                      0x3056
#define EGL_NONE                        0x3038
#define EGL_VENDOR                      0x3053
#define EGL_EXTENSIONS                  0x3055
#define EGL_CONTEXT_CLIENT_VERSION      0x3098
#define EGL_IMAGE_PRESERVED_KHR         0x30D2
#define EGL_NATIVE_BUFFER_ANDROID       0x3140
#define EGL_SYNC_NATIVE_FENCE_ANDROID   0x3144

#define GL_COLOR_BUFFER_BIT             0x00004000U
#define GL_TRIANGLES                    0x0004U
#define GL_TEXTURE_2D                   0x0DE1U
#define GL_TEXTURE_EXTERNAL_OES         0x8D65U
#define GL_UNSIGNED_BYTE                0x1401U
#define GL_FLOAT                        0x1406U
#define GL_RGBA                         0x1908U
#define GL_VENDOR                       0x1F00U
#define GL_RENDERER                     0x1F01U
#define GL_VERSION                      0x1F02U
#define GL_NEAREST                      0x2600
#define GL_TEXTURE_MAG_FILTER           0x2800U
#define GL_TEXTURE_MIN_FILTER           0x2801U
#define GL_TEXTURE_WRAP_S               0x2802U
#define GL_TEXTURE_WRAP_T               0x2803U
#define GL_CLAMP_TO_EDGE                0x812F
#define GL_FRAGMENT_SHADER              0x8B30U
#define GL_VERTEX_SHADER                0x8B31U
#define GL_COMPILE_STATUS               0x8B81U
#define GL_LINK_STATUS                  0x8B82U
#define GL_ARRAY_BUFFER                 0x8892U
#define GL_STATIC_DRAW                  0x88E4U
#define GL_TEXTURE0                     0x84C0U
#define GL_FRAMEBUFFER                  0x8D40U
#define GL_COLOR_ATTACHMENT0            0x8CE0U
#define GL_FRAMEBUFFER_COMPLETE         0x8CD5U

/* Minimal Vulkan 1.1 structs for P2C-1 & P2C-5 */
typedef int32_t VkResult;
typedef uint32_t VkFlags;
typedef uint64_t VkDeviceSize;
typedef void *VkInstance;
typedef void *VkPhysicalDevice;
typedef void *VkDevice;
typedef void *VkQueue;
typedef void *VkCommandBuffer;
typedef uint64_t VkBuffer;
typedef uint64_t VkDeviceMemory;
typedef uint64_t VkCommandPool;
typedef uint64_t VkFence;
typedef void *(*PFN_vkVoidFunction)(void);

#define VK_SUCCESS                      0
#define VK_MAKE_VER(maj, min, pat)      ((((uint32_t)(maj)) << 22) | (((uint32_t)(min)) << 12) | ((uint32_t)(pat)))

typedef struct vk_app_info {
    int32_t sType;
    uint32_t pad0;
    const void *pNext;
    const char *pApplicationName;
    uint32_t applicationVersion;
    const char *pEngineName;
    uint32_t engineVersion;
    uint32_t apiVersion;
    uint32_t pad1;
} vk_app_info_t;

typedef struct vk_inst_ci {
    int32_t sType;
    uint32_t pad0;
    const void *pNext;
    VkFlags flags;
    const vk_app_info_t *pApplicationInfo;
    uint32_t enabledLayerCount;
    const char *const *ppEnabledLayerNames;
    uint32_t enabledExtensionCount;
    const char *const *ppEnabledExtensionNames;
} vk_inst_ci_t;

typedef struct vk_phys_dev_props {
    uint32_t apiVersion;
    uint32_t driverVersion;
    uint32_t vendorID;
    uint32_t deviceID;
    uint32_t deviceType;
    char     deviceName[256];
    uint8_t  pipelineCacheUUID[16];
    uint8_t  limits_and_sparse[1024];
} vk_phys_dev_props_t;

typedef struct vk_queue_fam_props {
    VkFlags  queueFlags;
    uint32_t queueCount;
    uint32_t timestampValidBits;
    uint32_t minImageTransferGranularity[3];
} vk_queue_fam_props_t;

typedef struct vk_mem_type {
    VkFlags  propertyFlags;
    uint32_t heapIndex;
} vk_mem_type_t;

typedef struct vk_mem_heap {
    VkDeviceSize size;
    VkFlags      flags;
    uint32_t     pad0;
} vk_mem_heap_t;

typedef struct vk_phys_mem_props {
    uint32_t      memoryTypeCount;
    vk_mem_type_t memoryTypes[32];
    uint32_t      memoryHeapCount;
    uint32_t      pad0;
    vk_mem_heap_t memoryHeaps[16];
} vk_phys_mem_props_t;

typedef struct vk_dev_q_ci {
    int32_t sType;
    uint32_t pad0;
    const void *pNext;
    VkFlags flags;
    uint32_t queueFamilyIndex;
    uint32_t queueCount;
    uint32_t pad1;
    const float *pQueuePriorities;
} vk_dev_q_ci_t;

typedef struct vk_dev_ci {
    int32_t sType;
    uint32_t pad0;
    const void *pNext;
    VkFlags flags;
    uint32_t queueCreateInfoCount;
    const vk_dev_q_ci_t *pQueueCreateInfos;
    uint32_t enabledLayerCount;
    const char *const *ppEnabledLayerNames;
    uint32_t enabledExtensionCount;
    const char *const *ppEnabledExtensionNames;
    const void *pEnabledFeatures;
} vk_dev_ci_t;

typedef struct vk_buf_ci {
    int32_t sType;
    uint32_t pad0;
    const void *pNext;
    VkFlags flags;
    VkDeviceSize size;
    VkFlags usage;
    int32_t sharingMode;
    uint32_t queueFamilyIndexCount;
    uint32_t pad1;
    const uint32_t *pQueueFamilyIndices;
} vk_buf_ci_t;

typedef struct vk_mem_reqs {
    VkDeviceSize size;
    VkDeviceSize alignment;
    uint32_t memoryTypeBits;
    uint32_t pad0;
} vk_mem_reqs_t;

typedef struct vk_mem_alloc {
    int32_t sType;
    uint32_t pad0;
    const void *pNext;
    VkDeviceSize allocationSize;
    uint32_t memoryTypeIndex;
    uint32_t pad1;
} vk_mem_alloc_t;

typedef struct vk_cmd_pool_ci {
    int32_t sType;
    uint32_t pad0;
    const void *pNext;
    VkFlags flags;
    uint32_t queueFamilyIndex;
} vk_cmd_pool_ci_t;

typedef struct vk_cmd_buf_ai {
    int32_t sType;
    uint32_t pad0;
    const void *pNext;
    VkCommandPool commandPool;
    int32_t level;
    uint32_t commandBufferCount;
} vk_cmd_buf_ai_t;

typedef struct vk_cmd_begin {
    int32_t sType;
    uint32_t pad0;
    const void *pNext;
    VkFlags flags;
    uint32_t pad1;
    const void *pInheritanceInfo;
} vk_cmd_begin_t;

typedef struct vk_fence_ci {
    int32_t sType;
    uint32_t pad0;
    const void *pNext;
    VkFlags flags;
    uint32_t pad1;
} vk_fence_ci_t;

typedef struct vk_submit {
    int32_t sType;
    uint32_t pad0;
    const void *pNext;
    uint32_t waitSemaphoreCount;
    uint32_t pad1;
    const uint64_t *pWaitSemaphores;
    const VkFlags *pWaitDstStageMask;
    uint32_t commandBufferCount;
    uint32_t pad2;
    const VkCommandBuffer *pCommandBuffers;
    uint32_t signalSemaphoreCount;
    uint32_t pad3;
    const uint64_t *pSignalSemaphores;
} vk_submit_t;

static void get_hybris_lib_dir(char *out, size_t cap) {
    const char *env = getenv("DIJUN_MALI_HYBRIS_DIR");
    if (!env || !env[0]) {
        env = "/data/vendor/dijun/mali_hybris/lib64";
    }
    snprintf(out, cap, "%s", env);
}

static int alloc_dmabuf_bytes(size_t sz) {
    static const char *const heaps[] = {
        "/dev/dma_heap/system",
        "/dev/dma_heap/system-uncached",
        NULL
    };
    for (size_t i = 0; heaps[i]; ++i) {
        int hfd = open(heaps[i], O_RDONLY | O_CLOEXEC);
        if (hfd < 0) continue;
        struct dma_heap_allocation_data req;
        memset(&req, 0, sizeof(req));
        req.len = sz;
        req.fd_flags = O_RDWR | O_CLOEXEC;
        int rc = ioctl(hfd, DMA_HEAP_IOCTL_ALLOC, &req);
        close(hfd);
        if (rc == 0 && (int)req.fd >= 0) {
            return (int)req.fd;
        }
    }
    return -1;
}

static void dmabuf_cpu_sync(int fd, uint64_t start_or_end, uint64_t rw_flags) {
#ifdef DMA_BUF_IOCTL_SYNC
    if (fd >= 0) {
        struct dma_buf_sync s;
        memset(&s, 0, sizeof(s));
        s.flags = start_or_end | rw_flags;
        (void)ioctl(fd, DMA_BUF_IOCTL_SYNC, &s);
    }
#else
    (void)fd; (void)start_or_end; (void)rw_flags;
#endif
}

/* =========================================================================
 * P2C-1: Real Mali Vulkan device creation + HOST_VISIBLE fill/submit/fence
 * ========================================================================= */
static int run_p2c_1_vulkan_submit(void) {
    char dir[512], vk_path[640];
    get_hybris_lib_dir(dir, sizeof(dir));
    snprintf(vk_path, sizeof(vk_path), "%s/libvulkan_dijun_dual.so", dir);

    void *vk_so = dlopen(vk_path, RTLD_NOW | RTLD_LOCAL);
    if (!vk_so) {
        printf("P2C_1_VK_SUBMIT=FAIL dlopen=%s err=%s\n", vk_path, dlerror());
        return 1;
    }

    typedef VkResult (*pfn_neg)(uint32_t *);
    typedef PFN_vkVoidFunction (*pfn_gipa)(VkInstance, const char *);
    pfn_neg fn_neg = (pfn_neg)dlsym(vk_so, "vk_icdNegotiateLoaderICDInterfaceVersion");
    pfn_gipa fn_gipa = (pfn_gipa)dlsym(vk_so, "vk_icdGetInstanceProcAddr");
    if (!fn_neg || !fn_gipa) {
        printf("P2C_1_VK_SUBMIT=FAIL missing_icd_entrypoints\n");
        return 1;
    }

    uint32_t icd_ver = 5U;
    if (fn_neg(&icd_ver) != VK_SUCCESS) {
        printf("P2C_1_VK_SUBMIT=FAIL negotiate_icd_version\n");
        return 1;
    }

    typedef VkResult (*pfn_CreateInstance)(const vk_inst_ci_t *, const void *, VkInstance *);
    typedef void     (*pfn_DestroyInstance)(VkInstance, const void *);
    typedef VkResult (*pfn_EnumPhysDevs)(VkInstance, uint32_t *, VkPhysicalDevice *);
    typedef void     (*pfn_GetPhysProps)(VkPhysicalDevice, vk_phys_dev_props_t *);
    typedef void     (*pfn_GetQFProps)(VkPhysicalDevice, uint32_t *, vk_queue_fam_props_t *);
    typedef void     (*pfn_GetMemProps)(VkPhysicalDevice, vk_phys_mem_props_t *);
    typedef VkResult (*pfn_CreateDevice)(VkPhysicalDevice, const vk_dev_ci_t *, const void *, VkDevice *);
    typedef PFN_vkVoidFunction (*pfn_GDPA)(VkDevice, const char *);

    pfn_CreateInstance fn_ci = (pfn_CreateInstance)fn_gipa(NULL, "vkCreateInstance");
    if (!fn_ci) {
        printf("P2C_1_VK_SUBMIT=FAIL missing_vkCreateInstance\n");
        return 1;
    }

    vk_app_info_t app;
    memset(&app, 0, sizeof(app));
    app.sType = 0; /* VK_STRUCTURE_TYPE_APPLICATION_INFO */
    app.pApplicationName = "dijun_mali_p2c_probe";
    app.applicationVersion = 1U;
    app.pEngineName = "dijun_hybris";
    app.engineVersion = 1U;
    app.apiVersion = VK_MAKE_VER(1, 1, 0);

    vk_inst_ci_t ici;
    memset(&ici, 0, sizeof(ici));
    ici.sType = 1; /* VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO */
    ici.pApplicationInfo = &app;

    VkInstance inst = NULL;
    VkResult rc = fn_ci(&ici, NULL, &inst);
    if (rc != VK_SUCCESS || !inst) {
        printf("P2C_1_VK_SUBMIT=FAIL vkCreateInstance rc=%d\n", rc);
        return 1;
    }

    pfn_DestroyInstance fn_di = (pfn_DestroyInstance)fn_gipa(inst, "vkDestroyInstance");
    pfn_EnumPhysDevs fn_epd = (pfn_EnumPhysDevs)fn_gipa(inst, "vkEnumeratePhysicalDevices");
    pfn_GetPhysProps fn_gpp = (pfn_GetPhysProps)fn_gipa(inst, "vkGetPhysicalDeviceProperties");
    pfn_GetQFProps fn_gqfp = (pfn_GetQFProps)fn_gipa(inst, "vkGetPhysicalDeviceQueueFamilyProperties");
    pfn_GetMemProps fn_gmp = (pfn_GetMemProps)fn_gipa(inst, "vkGetPhysicalDeviceMemoryProperties");
    pfn_CreateDevice fn_cd = (pfn_CreateDevice)fn_gipa(inst, "vkCreateDevice");
    pfn_GDPA fn_gdpa = (pfn_GDPA)fn_gipa(inst, "vkGetDeviceProcAddr");
    if (!fn_epd || !fn_gpp || !fn_gqfp || !fn_gmp || !fn_cd || !fn_gdpa) {
        printf("P2C_1_VK_SUBMIT=FAIL missing_instance_procs\n");
        if (fn_di) fn_di(inst, NULL);
        return 1;
    }

    uint32_t pd_cnt = 0;
    VkPhysicalDevice pds[8] = {0};
    if (fn_epd(inst, &pd_cnt, NULL) != VK_SUCCESS || pd_cnt == 0) {
        printf("P2C_1_VK_SUBMIT=FAIL zero_physical_devices\n");
        if (fn_di) fn_di(inst, NULL);
        return 1;
    }
    if (pd_cnt > 8U) pd_cnt = 8U;
    if (fn_epd(inst, &pd_cnt, pds) != VK_SUCCESS) {
        printf("P2C_1_VK_SUBMIT=FAIL enumerate_physical_devices\n");
        if (fn_di) fn_di(inst, NULL);
        return 1;
    }

    VkPhysicalDevice chosen_pd = NULL;
    vk_phys_dev_props_t chosen_props;
    memset(&chosen_props, 0, sizeof(chosen_props));
    for (uint32_t i = 0; i < pd_cnt; ++i) {
        vk_phys_dev_props_t pr;
        memset(&pr, 0, sizeof(pr));
        fn_gpp(pds[i], &pr);
        if (strstr(pr.deviceName, "Mali-G925") != NULL || (!chosen_pd && strstr(pr.deviceName, "Mali") != NULL)) {
            chosen_pd = pds[i];
            chosen_props = pr;
            if (strstr(pr.deviceName, "Mali-G925") != NULL) break;
        }
    }
    if (!chosen_pd || strstr(chosen_props.deviceName, "Mali-G925") == NULL) {
        printf("P2C_1_VK_SUBMIT=FAIL Mali-G925_not_matched dev=\"%s\"\n", chosen_props.deviceName);
        if (fn_di) fn_di(inst, NULL);
        return 1;
    }

    uint32_t qf_cnt = 0;
    vk_queue_fam_props_t qfs[16];
    memset(qfs, 0, sizeof(qfs));
    fn_gqfp(chosen_pd, &qf_cnt, NULL);
    if (qf_cnt > 16U) qf_cnt = 16U;
    fn_gqfp(chosen_pd, &qf_cnt, qfs);
    uint32_t qfi = 0U;
    for (uint32_t i = 0; i < qf_cnt; ++i) {
        /* Prefer queue family with COMPUTE (0x2) or GRAPHICS (0x1) */
        if ((qfs[i].queueFlags & 0x3U) != 0U && qfs[i].queueCount > 0U) {
            qfi = i;
            break;
        }
    }

    float q_prio = 1.0f;
    vk_dev_q_ci_t qci;
    memset(&qci, 0, sizeof(qci));
    qci.sType = 2; /* VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO */
    qci.queueFamilyIndex = qfi;
    qci.queueCount = 1U;
    qci.pQueuePriorities = &q_prio;

    vk_dev_ci_t dci;
    memset(&dci, 0, sizeof(dci));
    dci.sType = 3; /* VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO */
    dci.queueCreateInfoCount = 1U;
    dci.pQueueCreateInfos = &qci;

    VkDevice dev = NULL;
    rc = fn_cd(chosen_pd, &dci, NULL, &dev);
    if (rc != VK_SUCCESS || !dev) {
        printf("P2C_1_VK_SUBMIT=FAIL vkCreateDevice rc=%d\n", rc);
        if (fn_di) fn_di(inst, NULL);
        return 1;
    }

    typedef void     (*pfn_DestroyDevice)(VkDevice, const void *);
    typedef void     (*pfn_GetDeviceQueue)(VkDevice, uint32_t, uint32_t, VkQueue *);
    typedef VkResult (*pfn_CreateBuffer)(VkDevice, const vk_buf_ci_t *, const void *, VkBuffer *);
    typedef void     (*pfn_DestroyBuffer)(VkDevice, VkBuffer, const void *);
    typedef void     (*pfn_GetBufMemReqs)(VkDevice, VkBuffer, vk_mem_reqs_t *);
    typedef VkResult (*pfn_AllocMem)(VkDevice, const vk_mem_alloc_t *, const void *, VkDeviceMemory *);
    typedef void     (*pfn_FreeMem)(VkDevice, VkDeviceMemory, const void *);
    typedef VkResult (*pfn_BindBufMem)(VkDevice, VkBuffer, VkDeviceMemory, VkDeviceSize);
    typedef VkResult (*pfn_MapMem)(VkDevice, VkDeviceMemory, VkDeviceSize, VkDeviceSize, VkFlags, void **);
    typedef void     (*pfn_UnmapMem)(VkDevice, VkDeviceMemory);
    typedef VkResult (*pfn_CreateCmdPool)(VkDevice, const vk_cmd_pool_ci_t *, const void *, VkCommandPool *);
    typedef void     (*pfn_DestroyCmdPool)(VkDevice, VkCommandPool, const void *);
    typedef VkResult (*pfn_AllocCmdBufs)(VkDevice, const vk_cmd_buf_ai_t *, VkCommandBuffer *);
    typedef VkResult (*pfn_BeginCmd)(VkCommandBuffer, const vk_cmd_begin_t *);
    typedef void     (*pfn_CmdFill)(VkCommandBuffer, VkBuffer, VkDeviceSize, VkDeviceSize, uint32_t);
    typedef VkResult (*pfn_EndCmd)(VkCommandBuffer);
    typedef VkResult (*pfn_CreateFence)(VkDevice, const vk_fence_ci_t *, const void *, VkFence *);
    typedef void     (*pfn_DestroyFence)(VkDevice, VkFence, const void *);
    typedef VkResult (*pfn_QueueSubmit)(VkQueue, uint32_t, const vk_submit_t *, VkFence);
    typedef VkResult (*pfn_WaitFences)(VkDevice, uint32_t, const VkFence *, uint32_t, uint64_t);

    pfn_DestroyDevice fn_dd = (pfn_DestroyDevice)fn_gdpa(dev, "vkDestroyDevice");
    pfn_GetDeviceQueue fn_gdq = (pfn_GetDeviceQueue)fn_gdpa(dev, "vkGetDeviceQueue");
    pfn_CreateBuffer fn_cb = (pfn_CreateBuffer)fn_gdpa(dev, "vkCreateBuffer");
    pfn_DestroyBuffer fn_db = (pfn_DestroyBuffer)fn_gdpa(dev, "vkDestroyBuffer");
    pfn_GetBufMemReqs fn_gbmr = (pfn_GetBufMemReqs)fn_gdpa(dev, "vkGetBufferMemoryRequirements");
    pfn_AllocMem fn_am = (pfn_AllocMem)fn_gdpa(dev, "vkAllocateMemory");
    pfn_FreeMem fn_fm = (pfn_FreeMem)fn_gdpa(dev, "vkFreeMemory");
    pfn_BindBufMem fn_bbm = (pfn_BindBufMem)fn_gdpa(dev, "vkBindBufferMemory");
    pfn_MapMem fn_mm = (pfn_MapMem)fn_gdpa(dev, "vkMapMemory");
    pfn_UnmapMem fn_um = (pfn_UnmapMem)fn_gdpa(dev, "vkUnmapMemory");
    pfn_CreateCmdPool fn_ccp = (pfn_CreateCmdPool)fn_gdpa(dev, "vkCreateCommandPool");
    pfn_DestroyCmdPool fn_dcp = (pfn_DestroyCmdPool)fn_gdpa(dev, "vkDestroyCommandPool");
    pfn_AllocCmdBufs fn_acb = (pfn_AllocCmdBufs)fn_gdpa(dev, "vkAllocateCommandBuffers");
    pfn_BeginCmd fn_bcmd = (pfn_BeginCmd)fn_gdpa(dev, "vkBeginCommandBuffer");
    pfn_CmdFill fn_fill = (pfn_CmdFill)fn_gdpa(dev, "vkCmdFillBuffer");
    pfn_EndCmd fn_ecmd = (pfn_EndCmd)fn_gdpa(dev, "vkEndCommandBuffer");
    pfn_CreateFence fn_cf = (pfn_CreateFence)fn_gdpa(dev, "vkCreateFence");
    pfn_DestroyFence fn_df = (pfn_DestroyFence)fn_gdpa(dev, "vkDestroyFence");
    pfn_QueueSubmit fn_qs = (pfn_QueueSubmit)fn_gdpa(dev, "vkQueueSubmit");
    pfn_WaitFences fn_wf = (pfn_WaitFences)fn_gdpa(dev, "vkWaitForFences");

    if (!fn_dd || !fn_gdq || !fn_cb || !fn_gbmr || !fn_am || !fn_bbm ||
        !fn_mm || !fn_um || !fn_ccp || !fn_acb || !fn_bcmd || !fn_fill ||
        !fn_ecmd || !fn_cf || !fn_qs || !fn_wf) {
        printf("P2C_1_VK_SUBMIT=FAIL missing_device_procs\n");
        if (fn_dd) fn_dd(dev, NULL);
        if (fn_di) fn_di(inst, NULL);
        return 1;
    }

    VkQueue queue = NULL;
    fn_gdq(dev, qfi, 0U, &queue);

    vk_buf_ci_t bci;
    memset(&bci, 0, sizeof(bci));
    bci.sType = 12; /* VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO */
    bci.size = 256ULL;
    bci.usage = 0x00000002U | 0x00000001U | 0x00000020U; /* TRANSFER_DST | TRANSFER_SRC | STORAGE */
    bci.sharingMode = 0;

    VkBuffer buf = 0ULL;
    if (fn_cb(dev, &bci, NULL, &buf) != VK_SUCCESS || !buf) {
        printf("P2C_1_VK_SUBMIT=FAIL vkCreateBuffer\n");
        fn_dd(dev, NULL);
        if (fn_di) fn_di(inst, NULL);
        return 1;
    }

    vk_mem_reqs_t mreqs;
    memset(&mreqs, 0, sizeof(mreqs));
    fn_gbmr(dev, buf, &mreqs);

    vk_phys_mem_props_t mprops;
    memset(&mprops, 0, sizeof(mprops));
    fn_gmp(chosen_pd, &mprops);

    uint32_t mem_idx = UINT32_MAX;
    /* Prefer HOST_VISIBLE (0x2) | HOST_COHERENT (0x4) == 0x6 */
    for (uint32_t i = 0; i < mprops.memoryTypeCount && i < 32U; ++i) {
        if ((mreqs.memoryTypeBits & (1U << i)) &&
            (mprops.memoryTypes[i].propertyFlags & 0x6U) == 0x6U) {
            mem_idx = i;
            break;
        }
    }
    if (mem_idx == UINT32_MAX) {
        for (uint32_t i = 0; i < mprops.memoryTypeCount && i < 32U; ++i) {
            if ((mreqs.memoryTypeBits & (1U << i)) &&
                (mprops.memoryTypes[i].propertyFlags & 0x2U) != 0U) {
                mem_idx = i;
                break;
            }
        }
    }
    if (mem_idx == UINT32_MAX) {
        printf("P2C_1_VK_SUBMIT=FAIL no_host_visible_mem_type\n");
        if (fn_db) fn_db(dev, buf, NULL);
        fn_dd(dev, NULL);
        if (fn_di) fn_di(inst, NULL);
        return 1;
    }

    vk_mem_alloc_t mai;
    memset(&mai, 0, sizeof(mai));
    mai.sType = 5; /* VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO */
    mai.allocationSize = mreqs.size < 256ULL ? 256ULL : mreqs.size;
    mai.memoryTypeIndex = mem_idx;

    VkDeviceMemory mem = 0ULL;
    if (fn_am(dev, &mai, NULL, &mem) != VK_SUCCESS || !mem ||
        fn_bbm(dev, buf, mem, 0ULL) != VK_SUCCESS) {
        printf("P2C_1_VK_SUBMIT=FAIL alloc_or_bind_mem\n");
        if (mem && fn_fm) fn_fm(dev, mem, NULL);
        if (fn_db) fn_db(dev, buf, NULL);
        fn_dd(dev, NULL);
        if (fn_di) fn_di(inst, NULL);
        return 1;
    }

    /* Pre-seed with poison pattern so readback proves GPU execution */
    void *mapped = NULL;
    if (fn_mm(dev, mem, 0ULL, 256ULL, 0U, &mapped) == VK_SUCCESS && mapped) {
        memset(mapped, 0x11, 256U);
        fn_um(dev, mem);
    }

    vk_cmd_pool_ci_t cpci = { 39, 0, NULL, 0x2U, qfi };
    VkCommandPool pool = 0ULL;
    VkCommandBuffer cmd = NULL;
    VkFence fence = 0ULL;
    int ok = 0;
    uint32_t matched_words = 0U;
    uint32_t first_word = 0U;

    if (fn_ccp(dev, &cpci, NULL, &pool) == VK_SUCCESS && pool) {
        vk_cmd_buf_ai_t cbai = { 40, 0, NULL, pool, 0, 1U };
        if (fn_acb(dev, &cbai, &cmd) == VK_SUCCESS && cmd) {
            vk_cmd_begin_t cbi = { 42, 0, NULL, 0x1U, 0, NULL };
            fn_bcmd(cmd, &cbi);
            fn_fill(cmd, buf, 0ULL, 256ULL, 0xCAFE2026U);
            fn_ecmd(cmd);

            vk_fence_ci_t fci = { 8, 0, NULL, 0U, 0U };
            if (fn_cf(dev, &fci, NULL, &fence) == VK_SUCCESS && fence) {
                vk_submit_t sub;
                memset(&sub, 0, sizeof(sub));
                sub.sType = 4; /* VK_STRUCTURE_TYPE_SUBMIT_INFO */
                sub.commandBufferCount = 1U;
                sub.pCommandBuffers = &cmd;
                if (fn_qs(queue, 1U, &sub, fence) == VK_SUCCESS &&
                    fn_wf(dev, 1U, &fence, 1U, 5000000000ULL) == VK_SUCCESS) {
                    void *rd = NULL;
                    if (fn_mm(dev, mem, 0ULL, 256ULL, 0U, &rd) == VK_SUCCESS && rd) {
                        const uint32_t *words = (const uint32_t *)rd;
                        first_word = words[0];
                        for (uint32_t w = 0; w < 64U; ++w) {
                            if (words[w] == 0xCAFE2026U) matched_words++;
                        }
                        fn_um(dev, mem);
                        ok = (matched_words == 64U);
                    }
                }
            }
        }
    }

    if (fence && fn_df) fn_df(dev, fence, NULL);
    if (pool && fn_dcp) fn_dcp(dev, pool, NULL);
    if (buf && fn_db) fn_db(dev, buf, NULL);
    if (mem && fn_fm) fn_fm(dev, mem, NULL);
    fn_dd(dev, NULL);
    if (fn_di) fn_di(inst, NULL);

    uint32_t api_maj = (chosen_props.apiVersion >> 22) & 0x7fU;
    uint32_t api_min = (chosen_props.apiVersion >> 12) & 0x3ffU;
    uint32_t api_pat = chosen_props.apiVersion & 0xfffU;
    printf("P2C_1_VK_SUBMIT=%s dev=\"%s\" api=%u.%u.%u drv=0x%x magic=0x%08X words=%u/64\n",
           ok ? "PASS" : "FAIL", chosen_props.deviceName,
           api_maj, api_min, api_pat, chosen_props.driverVersion,
           first_word, matched_words);
    return ok ? 0 : 1;
}

/* =========================================================================
 * Shared EGL / GLES context & proc bundle for P2C-2 / P2C-3 / P2C-4
 * ========================================================================= */
typedef struct p2c_gl_env {
    void       *egl_so;
    void       *gles_so;
    EGLDisplay  dpy;
    EGLConfig   pbuf_cfg;
    EGLConfig   win_cfg;
    EGLSurface  pbuf;
    EGLContext  ctx;

    EGLDisplay  (*eglGetDisplay)(EGLNativeDisplayType);
    EGLBoolean  (*eglInitialize)(EGLDisplay, EGLint *, EGLint *);
    EGLBoolean  (*eglChooseConfig)(EGLDisplay, const EGLint *, EGLConfig *, EGLint, EGLint *);
    EGLSurface  (*eglCreatePbufferSurface)(EGLDisplay, EGLConfig, const EGLint *);
    EGLSurface  (*eglCreateWindowSurface)(EGLDisplay, EGLConfig, EGLNativeWindowType, const EGLint *);
    EGLContext  (*eglCreateContext)(EGLDisplay, EGLConfig, EGLContext, const EGLint *);
    EGLBoolean  (*eglMakeCurrent)(EGLDisplay, EGLSurface, EGLSurface, EGLContext);
    EGLBoolean  (*eglSwapBuffers)(EGLDisplay, EGLSurface);
    EGLBoolean  (*eglDestroySurface)(EGLDisplay, EGLSurface);
    EGLBoolean  (*eglDestroyContext)(EGLDisplay, EGLContext);
    EGLBoolean  (*eglTerminate)(EGLDisplay);
    EGLint      (*eglGetError)(void);
    const char *(*eglQueryString)(EGLDisplay, EGLint);
    void       *(*eglGetProcAddress)(const char *);
    EGLImageKHR (*eglCreateImageKHR)(EGLDisplay, EGLContext, EGLenum, EGLClientBuffer, const EGLint *);
    EGLBoolean  (*eglDestroyImageKHR)(EGLDisplay, EGLImageKHR);
    EGLSyncKHR  (*eglCreateSyncKHR)(EGLDisplay, EGLenum, const EGLint *);
    EGLBoolean  (*eglDestroySyncKHR)(EGLDisplay, EGLSyncKHR);
    EGLint      (*eglDupNativeFenceFDANDROID)(EGLDisplay, EGLSyncKHR);

    const GLubyte *(*glGetString)(GLenum);
    GLenum      (*glGetError)(void);
    void        (*glViewport)(GLint, GLint, GLsizei, GLsizei);
    void        (*glClearColor)(GLfloat, GLfloat, GLfloat, GLfloat);
    void        (*glClear)(GLbitfield);
    void        (*glFinish)(void);
    void        (*glFlush)(void);
    void        (*glGenTextures)(GLsizei, GLuint *);
    void        (*glDeleteTextures)(GLsizei, const GLuint *);
    void        (*glBindTexture)(GLenum, GLuint);
    void        (*glTexParameteri)(GLenum, GLenum, GLint);
    void        (*glActiveTexture)(GLenum);
    void        (*glGenFramebuffers)(GLsizei, GLuint *);
    void        (*glDeleteFramebuffers)(GLsizei, const GLuint *);
    void        (*glBindFramebuffer)(GLenum, GLuint);
    void        (*glFramebufferTexture2D)(GLenum, GLenum, GLenum, GLuint, GLint);
    GLenum      (*glCheckFramebufferStatus)(GLenum);
    void        (*glReadPixels)(GLint, GLint, GLsizei, GLsizei, GLenum, GLenum, void *);
    void        (*glEGLImageTargetTexture2DOES)(GLenum, void *);
    GLuint      (*glCreateShader)(GLenum);
    void        (*glDeleteShader)(GLuint);
    void        (*glShaderSource)(GLuint, GLsizei, const GLchar *const *, const GLint *);
    void        (*glCompileShader)(GLuint);
    void        (*glGetShaderiv)(GLuint, GLenum, GLint *);
    GLuint      (*glCreateProgram)(void);
    void        (*glDeleteProgram)(GLuint);
    void        (*glAttachShader)(GLuint, GLuint);
    void        (*glLinkProgram)(GLuint);
    void        (*glGetProgramiv)(GLuint, GLenum, GLint *);
    void        (*glUseProgram)(GLuint);
    GLint       (*glGetUniformLocation)(GLuint, const GLchar *);
    void        (*glUniform1i)(GLint, GLint);
    GLint       (*glGetAttribLocation)(GLuint, const GLchar *);
    void        (*glEnableVertexAttribArray)(GLuint);
    void        (*glVertexAttribPointer)(GLuint, GLint, GLenum, GLboolean, GLsizei, const void *);
    void        (*glDrawArrays)(GLenum, GLint, GLsizei);
    void        (*glGenBuffers)(GLsizei, GLuint *);
    void        (*glDeleteBuffers)(GLsizei, const GLuint *);
    void        (*glBindBuffer)(GLenum, GLuint);
    void        (*glBufferData)(GLenum, intptr_t, const void *, GLenum);
} p2c_gl_env_t;

static int init_p2c_gl_env(p2c_gl_env_t *g) {
    memset(g, 0, sizeof(*g));
    char dir[512], egl_p[640], gles_p[640];
    get_hybris_lib_dir(dir, sizeof(dir));
    snprintf(egl_p, sizeof(egl_p), "%s/libEGL_dijun_dual.so", dir);
    snprintf(gles_p, sizeof(gles_p), "%s/libGLESv2_dijun_dual.so", dir);

    g->egl_so = dlopen(egl_p, RTLD_NOW | RTLD_LOCAL);
    g->gles_so = dlopen(gles_p, RTLD_NOW | RTLD_LOCAL);
    if (!g->egl_so || !g->gles_so) {
        printf("P2C_GL_ENV=FAIL dlopen egl=%p gles=%p err=%s\n",
               g->egl_so, g->gles_so, dlerror());
        return -1;
    }

#define LOAD_EGL(f) *(void **)(&g->f) = dlsym(g->egl_so, #f)
    LOAD_EGL(eglGetDisplay);
    LOAD_EGL(eglInitialize);
    LOAD_EGL(eglChooseConfig);
    LOAD_EGL(eglCreatePbufferSurface);
    LOAD_EGL(eglCreateWindowSurface);
    LOAD_EGL(eglCreateContext);
    LOAD_EGL(eglMakeCurrent);
    LOAD_EGL(eglSwapBuffers);
    LOAD_EGL(eglDestroySurface);
    LOAD_EGL(eglDestroyContext);
    LOAD_EGL(eglTerminate);
    LOAD_EGL(eglGetError);
    LOAD_EGL(eglQueryString);
    LOAD_EGL(eglGetProcAddress);
#undef LOAD_EGL

    if (!g->eglGetDisplay || !g->eglInitialize || !g->eglChooseConfig ||
        !g->eglCreatePbufferSurface || !g->eglCreateWindowSurface ||
        !g->eglCreateContext || !g->eglMakeCurrent || !g->eglGetProcAddress) {
        return -1;
    }

    g->dpy = g->eglGetDisplay(EGL_DEFAULT_DISPLAY);
    EGLint maj = 0, min = 0;
    if (g->dpy == EGL_NO_DISPLAY || !g->eglInitialize(g->dpy, &maj, &min)) {
        return -1;
    }

    const EGLint pb_cfg_al[] = {
        EGL_SURFACE_TYPE, EGL_PBUFFER_BIT,
        EGL_RENDERABLE_TYPE, EGL_OPENGL_ES3_BIT,
        EGL_RED_SIZE, 8, EGL_GREEN_SIZE, 8, EGL_BLUE_SIZE, 8, EGL_ALPHA_SIZE, 8,
        EGL_NONE
    };
    EGLint ncfg = 0;
    if (!g->eglChooseConfig(g->dpy, pb_cfg_al, &g->pbuf_cfg, 1, &ncfg) || ncfg < 1) {
        return -1;
    }

    const EGLint win_cfg_al[] = {
        EGL_SURFACE_TYPE, EGL_WINDOW_BIT,
        EGL_RENDERABLE_TYPE, EGL_OPENGL_ES3_BIT,
        EGL_RED_SIZE, 8, EGL_GREEN_SIZE, 8, EGL_BLUE_SIZE, 8, EGL_ALPHA_SIZE, 8,
        EGL_NONE
    };
    ncfg = 0;
    if (!g->eglChooseConfig(g->dpy, win_cfg_al, &g->win_cfg, 1, &ncfg) || ncfg < 1) {
        g->win_cfg = g->pbuf_cfg;
    }

    const EGLint pb_al[] = { EGL_WIDTH, 16, EGL_HEIGHT, 16, EGL_NONE };
    g->pbuf = g->eglCreatePbufferSurface(g->dpy, g->pbuf_cfg, pb_al);
    const EGLint ctx_al[] = { EGL_CONTEXT_CLIENT_VERSION, 3, EGL_NONE };
    g->ctx = g->eglCreateContext(g->dpy, g->pbuf_cfg, EGL_NO_CONTEXT, ctx_al);
    if (g->pbuf == EGL_NO_SURFACE || g->ctx == EGL_NO_CONTEXT ||
        !g->eglMakeCurrent(g->dpy, g->pbuf, g->pbuf, g->ctx)) {
        return -1;
    }

    *(void **)(&g->eglCreateImageKHR) = g->eglGetProcAddress("eglCreateImageKHR");
    *(void **)(&g->eglDestroyImageKHR) = g->eglGetProcAddress("eglDestroyImageKHR");
    *(void **)(&g->eglCreateSyncKHR) = g->eglGetProcAddress("eglCreateSyncKHR");
    *(void **)(&g->eglDestroySyncKHR) = g->eglGetProcAddress("eglDestroySyncKHR");
    *(void **)(&g->eglDupNativeFenceFDANDROID) = g->eglGetProcAddress("eglDupNativeFenceFDANDROID");

#define LOAD_GL(f) do { \
    *(void **)(&g->f) = dlsym(g->gles_so, #f); \
    if (!g->f) *(void **)(&g->f) = g->eglGetProcAddress(#f); \
} while (0)
    LOAD_GL(glGetString);
    LOAD_GL(glGetError);
    LOAD_GL(glViewport);
    LOAD_GL(glClearColor);
    LOAD_GL(glClear);
    LOAD_GL(glFinish);
    LOAD_GL(glFlush);
    LOAD_GL(glGenTextures);
    LOAD_GL(glDeleteTextures);
    LOAD_GL(glBindTexture);
    LOAD_GL(glTexParameteri);
    LOAD_GL(glActiveTexture);
    LOAD_GL(glGenFramebuffers);
    LOAD_GL(glDeleteFramebuffers);
    LOAD_GL(glBindFramebuffer);
    LOAD_GL(glFramebufferTexture2D);
    LOAD_GL(glCheckFramebufferStatus);
    LOAD_GL(glReadPixels);
    LOAD_GL(glEGLImageTargetTexture2DOES);
    LOAD_GL(glCreateShader);
    LOAD_GL(glDeleteShader);
    LOAD_GL(glShaderSource);
    LOAD_GL(glCompileShader);
    LOAD_GL(glGetShaderiv);
    LOAD_GL(glCreateProgram);
    LOAD_GL(glDeleteProgram);
    LOAD_GL(glAttachShader);
    LOAD_GL(glLinkProgram);
    LOAD_GL(glGetProgramiv);
    LOAD_GL(glUseProgram);
    LOAD_GL(glGetUniformLocation);
    LOAD_GL(glUniform1i);
    LOAD_GL(glGetAttribLocation);
    LOAD_GL(glEnableVertexAttribArray);
    LOAD_GL(glVertexAttribPointer);
    LOAD_GL(glDrawArrays);
    LOAD_GL(glGenBuffers);
    LOAD_GL(glDeleteBuffers);
    LOAD_GL(glBindBuffer);
    LOAD_GL(glBufferData);
#undef LOAD_GL

    return (g->eglCreateImageKHR && g->glEGLImageTargetTexture2DOES && g->glGenFramebuffers) ? 0 : -1;
}

static void fini_p2c_gl_env(p2c_gl_env_t *g) {
    if (g->dpy != EGL_NO_DISPLAY) {
        if (g->eglMakeCurrent) g->eglMakeCurrent(g->dpy, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT);
        if (g->ctx != EGL_NO_CONTEXT && g->eglDestroyContext) g->eglDestroyContext(g->dpy, g->ctx);
        if (g->pbuf != EGL_NO_SURFACE && g->eglDestroySurface) g->eglDestroySurface(g->dpy, g->pbuf);
        if (g->eglTerminate) g->eglTerminate(g->dpy);
    }
}

/* =========================================================================
 * P2C-2: DMA-BUF zero-copy EGLImage render -> CPU mmap green pixel verify
 * ========================================================================= */
static int run_p2c_2_dmabuf_eglimage_green(p2c_gl_env_t *g) {
    const int w = 64, h = 64, stride = 256, sz = 16384;
    int fd = alloc_dmabuf_bytes((size_t)sz);
    if (fd < 0) {
        printf("P2C_2_DMABUF_EGLIMAGE_RGBA=FAIL dma_heap_alloc errno=%d\n", errno);
        return 1;
    }

    /* Pre-fill with non-green sentinel via CPU mmap */
    dmabuf_cpu_sync(fd, DMA_BUF_SYNC_START, DMA_BUF_SYNC_WRITE);
    void *pre = mmap(NULL, (size_t)sz, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (pre != MAP_FAILED) {
        memset(pre, 0x5A, (size_t)sz);
        munmap(pre, (size_t)sz);
    }
    dmabuf_cpu_sync(fd, DMA_BUF_SYNC_END, DMA_BUF_SYNC_WRITE);

    dijun_ohos_buffer_handle_t bh;
    memset(&bh, 0, sizeof(bh));
    bh.fd = fd;
    bh.width = w;
    bh.height = h;
    bh.stride = stride;
    bh.size = sz;
    bh.format = DIJUN_OHOS_FMT_RGBA_8888;
    bh.usage = DIJUN_HBM_USE_MEM_DMA | DIJUN_HBM_USE_HW_RENDER |
               DIJUN_HBM_USE_HW_TEXTURE | DIJUN_HBM_USE_CPU_READ_OFTEN;

    const EGLint img_al[] = { EGL_IMAGE_PRESERVED_KHR, EGL_TRUE, EGL_NONE };
    EGLImageKHR img = g->eglCreateImageKHR(g->dpy, EGL_NO_CONTEXT, EGL_NATIVE_BUFFER_ANDROID,
                                           (EGLClientBuffer)&bh, img_al);
    if (img == EGL_NO_IMAGE_KHR) {
        printf("P2C_2_DMABUF_EGLIMAGE_RGBA=FAIL eglCreateImageKHR err=0x%x\n", g->eglGetError());
        close(fd);
        return 1;
    }

    GLuint tex = 0, fbo = 0;
    g->glGenTextures(1, &tex);
    g->glBindTexture(GL_TEXTURE_2D, tex);
    g->glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
    g->glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_NEAREST);
    g->glEGLImageTargetTexture2DOES(GL_TEXTURE_2D, img);

    g->glGenFramebuffers(1, &fbo);
    g->glBindFramebuffer(GL_FRAMEBUFFER, fbo);
    g->glFramebufferTexture2D(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_TEXTURE_2D, tex, 0);
    GLenum fb_st = g->glCheckFramebufferStatus(GL_FRAMEBUFFER);
    if (fb_st != GL_FRAMEBUFFER_COMPLETE) {
        printf("P2C_2_DMABUF_EGLIMAGE_RGBA=FAIL fbo_incomplete=0x%x\n", fb_st);
        g->glBindFramebuffer(GL_FRAMEBUFFER, 0);
        g->glDeleteFramebuffers(1, &fbo);
        g->glDeleteTextures(1, &tex);
        if (g->eglDestroyImageKHR) g->eglDestroyImageKHR(g->dpy, img);
        close(fd);
        return 1;
    }

    g->glViewport(0, 0, w, h);
    g->glClearColor(0.0f, 1.0f, 0.0f, 1.0f);
    g->glClear(GL_COLOR_BUFFER_BIT);
    g->glFinish();
    g->glBindFramebuffer(GL_FRAMEBUFFER, 0);

    uint32_t matched_px = 0U;
    uint8_t sample[4] = {0, 0, 0, 0};
    dmabuf_cpu_sync(fd, DMA_BUF_SYNC_START, DMA_BUF_SYNC_READ);
    const uint8_t *rd = (const uint8_t *)mmap(NULL, (size_t)sz, PROT_READ, MAP_SHARED, fd, 0);
    if (rd != MAP_FAILED) {
        memcpy(sample, rd + (32 * stride + 32 * 4), 4U);
        for (int y = 0; y < h; ++y) {
            const uint8_t *row = rd + y * stride;
            for (int x = 0; x < w; ++x) {
                const uint8_t *p = row + x * 4;
                if (p[0] == 0U && p[1] == 255U && p[2] == 0U && p[3] == 255U) {
                    matched_px++;
                }
            }
        }
        munmap((void *)rd, (size_t)sz);
    }
    dmabuf_cpu_sync(fd, DMA_BUF_SYNC_END, DMA_BUF_SYNC_READ);

    g->glDeleteFramebuffers(1, &fbo);
    g->glDeleteTextures(1, &tex);
    if (g->eglDestroyImageKHR) g->eglDestroyImageKHR(g->dpy, img);
    close(fd);

    int ok = (matched_px == (uint32_t)(w * h));
    printf("P2C_2_DMABUF_EGLIMAGE_RGBA=%s px=(%u,%u,%u,%u) verified_pixels=%u/%d\n",
           ok ? "PASS" : "FAIL", sample[0], sample[1], sample[2], sample[3],
           matched_px, w * h);
    return ok ? 0 : 1;
}

/* =========================================================================
 * P2C-3: OHNativeWindow -> ANativeWindow swapchain zero-copy + fence verify
 * ========================================================================= */
typedef struct p2c_nwb_slot {
    uint32_t magic;
    int      refs;
    dijun_ohos_buffer_handle_t bh;
} p2c_nwb_slot_t;

typedef struct p2c_nw_queue {
    uint32_t magic;
    int      refs;
    int32_t  width;
    int32_t  height;
    int32_t  format;
    uint64_t usage;
    int32_t  swap_interval;
    int32_t  transform;
    uint32_t next_slot;
    int      flushed_count;
    int      aborted_count;
    int      fence_seen;
    int      fence_poll_ok;
    p2c_nwb_slot_t *last_flushed;
    p2c_nwb_slot_t  slots[2];
} p2c_nw_queue_t;

#define P2C_NW_MAGIC  0x50324357U
#define P2C_NWB_MAGIC 0x50324342U

static int32_t p2c_nw_ref(void *obj) {
    if (!obj) return -1;
    uint32_t m = *(const uint32_t *)obj;
    if (m == P2C_NW_MAGIC) __atomic_fetch_add(&((p2c_nw_queue_t *)obj)->refs, 1, __ATOMIC_RELAXED);
    else if (m == P2C_NWB_MAGIC) __atomic_fetch_add(&((p2c_nwb_slot_t *)obj)->refs, 1, __ATOMIC_RELAXED);
    return 0;
}

static int32_t p2c_nw_unref(void *obj) {
    if (!obj) return -1;
    uint32_t m = *(const uint32_t *)obj;
    if (m == P2C_NW_MAGIC) __atomic_fetch_sub(&((p2c_nw_queue_t *)obj)->refs, 1, __ATOMIC_ACQ_REL);
    else if (m == P2C_NWB_MAGIC) __atomic_fetch_sub(&((p2c_nwb_slot_t *)obj)->refs, 1, __ATOMIC_ACQ_REL);
    return 0;
}

static int32_t p2c_nw_opt(void *win, int code, ...) {
    p2c_nw_queue_t *q = (p2c_nw_queue_t *)win;
    if (!q || q->magic != P2C_NW_MAGIC) return -1;
    __builtin_va_list ap;
    __builtin_va_start(ap, code);
    switch (code) {
    case DIJUN_OHOS_SET_BUFFER_GEOMETRY:
        q->width = __builtin_va_arg(ap, int32_t);
        q->height = __builtin_va_arg(ap, int32_t);
        break;
    case DIJUN_OHOS_GET_BUFFER_GEOMETRY: {
        int32_t *ph = __builtin_va_arg(ap, int32_t *);
        int32_t *pw = __builtin_va_arg(ap, int32_t *);
        if (ph) *ph = q->height;
        if (pw) *pw = q->width;
        break;
    }
    case DIJUN_OHOS_GET_FORMAT: {
        int32_t *pf = __builtin_va_arg(ap, int32_t *);
        if (pf) *pf = q->format;
        break;
    }
    case DIJUN_OHOS_SET_FORMAT:
        q->format = __builtin_va_arg(ap, int32_t);
        break;
    case DIJUN_OHOS_GET_USAGE: {
        uint64_t *pu = __builtin_va_arg(ap, uint64_t *);
        if (pu) *pu = q->usage;
        break;
    }
    case DIJUN_OHOS_SET_USAGE:
        q->usage = __builtin_va_arg(ap, uint64_t);
        break;
    case DIJUN_OHOS_SET_SWAP_INTERVAL:
        q->swap_interval = __builtin_va_arg(ap, int32_t);
        break;
    case DIJUN_OHOS_SET_TRANSFORM:
        q->transform = __builtin_va_arg(ap, int32_t);
        break;
    default:
        break;
    }
    __builtin_va_end(ap);
    return 0;
}

static int32_t p2c_nw_request(void *win, void **out_nwb, int *out_fence) {
    p2c_nw_queue_t *q = (p2c_nw_queue_t *)win;
    if (!q || !out_nwb || !out_fence) return -1;
    uint32_t idx = (q->next_slot++) & 1U;
    *out_nwb = &q->slots[idx];
    *out_fence = -1;
    return 0;
}

static int32_t p2c_nw_flush(void *win, void *nwb, int fence, dijun_ohos_region_t region) {
    (void)region;
    p2c_nw_queue_t *q = (p2c_nw_queue_t *)win;
    if (!q || !nwb) {
        if (fence >= 0) close(fence);
        return -1;
    }
    q->flushed_count++;
    q->last_flushed = (p2c_nwb_slot_t *)nwb;
    if (fence >= 0) {
        q->fence_seen++;
        struct pollfd pfd = { .fd = fence, .events = POLLIN, .revents = 0 };
        int prc = poll(&pfd, 1, 3000);
        if (prc < 0) q->fence_poll_ok = 0;
        close(fence);
    }
    return 0;
}

static int32_t p2c_nw_abort(void *win, void *nwb) {
    p2c_nw_queue_t *q = (p2c_nw_queue_t *)win;
    (void)nwb;
    if (q) q->aborted_count++;
    return 0;
}

static dijun_ohos_buffer_handle_t *p2c_nw_get_bh(void *nwb) {
    if (!nwb) return NULL;
    p2c_nwb_slot_t *s = (p2c_nwb_slot_t *)nwb;
    if (s->magic == P2C_NWB_MAGIC) return &s->bh;
    return NULL;
}

static int run_p2c_3_swapchain_blue(p2c_gl_env_t *g) {
    const int w = 64, h = 64, stride = 256, sz = 16384;
    p2c_nw_queue_t wq;
    memset(&wq, 0, sizeof(wq));
    wq.magic = P2C_NW_MAGIC;
    wq.width = w;
    wq.height = h;
    wq.format = DIJUN_OHOS_FMT_RGBA_8888;
    wq.usage = DIJUN_HBM_USE_MEM_DMA | DIJUN_HBM_USE_HW_RENDER | DIJUN_HBM_USE_HW_COMPOSER;
    wq.fence_poll_ok = 1;

    for (int i = 0; i < 2; ++i) {
        int fd = alloc_dmabuf_bytes((size_t)sz);
        if (fd < 0) {
            if (i == 1) close(wq.slots[0].bh.fd);
            printf("P2C_3_SWAPCHAIN_ZEROCOPY=FAIL dma_heap_alloc\n");
            return 1;
        }
        dmabuf_cpu_sync(fd, DMA_BUF_SYNC_START, DMA_BUF_SYNC_WRITE);
        void *m = mmap(NULL, (size_t)sz, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        if (m != MAP_FAILED) {
            memset(m, 0x33, (size_t)sz);
            munmap(m, (size_t)sz);
        }
        dmabuf_cpu_sync(fd, DMA_BUF_SYNC_END, DMA_BUF_SYNC_WRITE);

        wq.slots[i].magic = P2C_NWB_MAGIC;
        wq.slots[i].bh.fd = fd;
        wq.slots[i].bh.width = w;
        wq.slots[i].bh.height = h;
        wq.slots[i].bh.stride = stride;
        wq.slots[i].bh.size = sz;
        wq.slots[i].bh.format = DIJUN_OHOS_FMT_RGBA_8888;
        wq.slots[i].bh.usage = wq.usage | DIJUN_HBM_USE_CPU_READ_OFTEN;
    }

    dijun_ohos_surface_ops_t ops;
    memset(&ops, 0, sizeof(ops));
    ops.nw_ref = p2c_nw_ref;
    ops.nw_unref = p2c_nw_unref;
    ops.nw_handle_opt = p2c_nw_opt;
    ops.nw_request_buffer = p2c_nw_request;
    ops.nw_flush_buffer = p2c_nw_flush;
    ops.nw_abort_buffer = p2c_nw_abort;
    ops.nw_get_buffer_handle = p2c_nw_get_bh;
    dijun_ohos_wsi_set_ops(&ops);

    EGLSurface wsurf = g->eglCreateWindowSurface(g->dpy, g->win_cfg, (EGLNativeWindowType)&wq, NULL);
    if (wsurf == EGL_NO_SURFACE || !g->eglMakeCurrent(g->dpy, wsurf, wsurf, g->ctx)) {
        printf("P2C_3_SWAPCHAIN_ZEROCOPY=FAIL eglCreateWindowSurface err=0x%x\n", g->eglGetError());
        if (wsurf != EGL_NO_SURFACE) g->eglDestroySurface(g->dpy, wsurf);
        g->eglMakeCurrent(g->dpy, g->pbuf, g->pbuf, g->ctx);
        dijun_ohos_wsi_set_ops(NULL);
        close(wq.slots[0].bh.fd);
        close(wq.slots[1].bh.fd);
        return 1;
    }

    int native_sync_ok = 1;
    /* Run 3 swaps to exercise both 2-slot rotation AND cached ANativeWindowBuffer reuse */
    for (int frame = 0; frame < 3; ++frame) {
        g->glViewport(0, 0, w, h);
        g->glClearColor(0.0f, 0.0f, 1.0f, 1.0f);
        g->glClear(GL_COLOR_BUFFER_BIT);

        if (frame == 0 && g->eglCreateSyncKHR && g->eglDestroySyncKHR && g->eglDupNativeFenceFDANDROID) {
            const EGLint sal[] = { EGL_NONE };
            EGLSyncKHR sync = g->eglCreateSyncKHR(g->dpy, EGL_SYNC_NATIVE_FENCE_ANDROID, sal);
            if (sync != EGL_NO_SYNC_KHR) {
                g->glFlush();
                int sfd = g->eglDupNativeFenceFDANDROID(g->dpy, sync);
                if (sfd >= 0) {
                    struct pollfd sp = { .fd = sfd, .events = POLLIN, .revents = 0 };
                    if (poll(&sp, 1, 3000) < 0) native_sync_ok = 0;
                    close(sfd);
                }
                g->eglDestroySyncKHR(g->dpy, sync);
            }
        }
        if (!g->eglSwapBuffers(g->dpy, wsurf)) {
            native_sync_ok = 0;
        }
    }
    g->glFinish();

    uint32_t blue_px = 0U;
    uint8_t sample[4] = {0, 0, 0, 0};
    if (wq.last_flushed && wq.last_flushed->bh.fd >= 0) {
        int qfd = wq.last_flushed->bh.fd;
        dmabuf_cpu_sync(qfd, DMA_BUF_SYNC_START, DMA_BUF_SYNC_READ);
        const uint8_t *rd = (const uint8_t *)mmap(NULL, (size_t)sz, PROT_READ, MAP_SHARED, qfd, 0);
        if (rd != MAP_FAILED) {
            memcpy(sample, rd + (32 * stride + 32 * 4), 4U);
            for (int y = 0; y < h; ++y) {
                const uint8_t *row = rd + y * stride;
                for (int x = 0; x < w; ++x) {
                    const uint8_t *p = row + x * 4;
                    if (p[0] == 0U && p[1] == 0U && p[2] == 255U && p[3] == 255U) {
                        blue_px++;
                    }
                }
            }
            munmap((void *)rd, (size_t)sz);
        }
        dmabuf_cpu_sync(qfd, DMA_BUF_SYNC_END, DMA_BUF_SYNC_READ);
    }

    g->eglMakeCurrent(g->dpy, g->pbuf, g->pbuf, g->ctx);
    g->eglDestroySurface(g->dpy, wsurf);
    dijun_ohos_wsi_set_ops(NULL);
    close(wq.slots[0].bh.fd);
    close(wq.slots[1].bh.fd);

    int refs_clean = (wq.refs == 0 && wq.slots[0].refs == 0 && wq.slots[1].refs == 0);
    int ok = (wq.flushed_count == 3 && blue_px == (uint32_t)(w * h) &&
              wq.fence_poll_ok && native_sync_ok && refs_clean);
    printf("P2C_3_SWAPCHAIN_ZEROCOPY=%s swaps=%d px=(%u,%u,%u,%u) verified_pixels=%u/%d fences=%d refs=%d/%d/%d\n",
           ok ? "PASS" : "FAIL", wq.flushed_count,
           sample[0], sample[1], sample[2], sample[3],
           blue_px, w * h, wq.fence_seen,
           wq.refs, wq.slots[0].refs, wq.slots[1].refs);
    return ok ? 0 : 1;
}

/* =========================================================================
 * P2C-4: DMA-BUF YUV NV12 & P010 zero-copy EGLImage import + OES sampling
 * ========================================================================= */
static GLuint compile_gl_prog(p2c_gl_env_t *g, const char *vs_src, const char *fs_src) {
    GLuint vs = g->glCreateShader(GL_VERTEX_SHADER);
    g->glShaderSource(vs, 1, &vs_src, NULL);
    g->glCompileShader(vs);
    GLint ok = 0;
    g->glGetShaderiv(vs, GL_COMPILE_STATUS, &ok);
    if (!ok) {
        g->glDeleteShader(vs);
        return 0U;
    }
    GLuint fs = g->glCreateShader(GL_FRAGMENT_SHADER);
    g->glShaderSource(fs, 1, &fs_src, NULL);
    g->glCompileShader(fs);
    ok = 0;
    g->glGetShaderiv(fs, GL_COMPILE_STATUS, &ok);
    if (!ok) {
        g->glDeleteShader(vs);
        g->glDeleteShader(fs);
        return 0U;
    }
    GLuint prog = g->glCreateProgram();
    g->glAttachShader(prog, vs);
    g->glAttachShader(prog, fs);
    g->glLinkProgram(prog);
    g->glDeleteShader(vs);
    g->glDeleteShader(fs);
    ok = 0;
    g->glGetProgramiv(prog, GL_LINK_STATUS, &ok);
    if (!ok) {
        g->glDeleteProgram(prog);
        return 0U;
    }
    return prog;
}

static int sample_yuv_dmabuf_to_rgba(p2c_gl_env_t *g, GLuint prog, GLuint vbo,
                                     const dijun_ohos_buffer_handle_t *bh, uint8_t out_px[4]) {
    memset(out_px, 0, 4U);
    EGLImageKHR img = g->eglCreateImageKHR(g->dpy, EGL_NO_CONTEXT, EGL_NATIVE_BUFFER_ANDROID,
                                           (EGLClientBuffer)bh, NULL);
    if (img == EGL_NO_IMAGE_KHR) {
        return -1;
    }

    GLuint yuv_tex = 0, dst_tex = 0, fbo = 0;
    g->glGenTextures(1, &yuv_tex);
    g->glActiveTexture(GL_TEXTURE0);
    g->glBindTexture(GL_TEXTURE_EXTERNAL_OES, yuv_tex);
    g->glTexParameteri(GL_TEXTURE_EXTERNAL_OES, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
    g->glTexParameteri(GL_TEXTURE_EXTERNAL_OES, GL_TEXTURE_MAG_FILTER, GL_NEAREST);
    g->glTexParameteri(GL_TEXTURE_EXTERNAL_OES, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
    g->glTexParameteri(GL_TEXTURE_EXTERNAL_OES, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
    g->glEGLImageTargetTexture2DOES(GL_TEXTURE_EXTERNAL_OES, img);
    if (g->glGetError() != 0U) {
        g->glDeleteTextures(1, &yuv_tex);
        if (g->eglDestroyImageKHR) g->eglDestroyImageKHR(g->dpy, img);
        return -2;
    }

    /* Use zero-copy RGBA DMA-BUF target for clean FBO readback */
    int rfd = alloc_dmabuf_bytes(16384U);
    if (rfd < 0) {
        g->glDeleteTextures(1, &yuv_tex);
        if (g->eglDestroyImageKHR) g->eglDestroyImageKHR(g->dpy, img);
        return -3;
    }
    dijun_ohos_buffer_handle_t rbh;
    memset(&rbh, 0, sizeof(rbh));
    rbh.fd = rfd;
    rbh.width = 64;
    rbh.height = 64;
    rbh.stride = 256;
    rbh.size = 16384;
    rbh.format = DIJUN_OHOS_FMT_RGBA_8888;
    rbh.usage = DIJUN_HBM_USE_MEM_DMA | DIJUN_HBM_USE_HW_RENDER | DIJUN_HBM_USE_HW_TEXTURE;
    EGLImageKHR rimg = g->eglCreateImageKHR(g->dpy, EGL_NO_CONTEXT, EGL_NATIVE_BUFFER_ANDROID,
                                            (EGLClientBuffer)&rbh, NULL);
    g->glGenTextures(1, &dst_tex);
    g->glBindTexture(GL_TEXTURE_2D, dst_tex);
    g->glEGLImageTargetTexture2DOES(GL_TEXTURE_2D, rimg);

    g->glGenFramebuffers(1, &fbo);
    g->glBindFramebuffer(GL_FRAMEBUFFER, fbo);
    g->glFramebufferTexture2D(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_TEXTURE_2D, dst_tex, 0);

    int rc = -4;
    if (g->glCheckFramebufferStatus(GL_FRAMEBUFFER) == GL_FRAMEBUFFER_COMPLETE) {
        g->glViewport(0, 0, 64, 64);
        g->glClearColor(0.0f, 0.0f, 0.0f, 1.0f);
        g->glClear(GL_COLOR_BUFFER_BIT);
        g->glUseProgram(prog);
        GLint u_loc = g->glGetUniformLocation(prog, "uTex");
        if (u_loc >= 0) g->glUniform1i(u_loc, 0);
        g->glActiveTexture(GL_TEXTURE0);
        g->glBindTexture(GL_TEXTURE_EXTERNAL_OES, yuv_tex);
        g->glBindBuffer(GL_ARRAY_BUFFER, vbo);
        GLint a_pos = g->glGetAttribLocation(prog, "aPos");
        if (a_pos >= 0) {
            g->glEnableVertexAttribArray((GLuint)a_pos);
            g->glVertexAttribPointer((GLuint)a_pos, 2, GL_FLOAT, 0, 2 * (int)sizeof(float), (const void *)0);
        }
        g->glDrawArrays(GL_TRIANGLES, 0, 3);
        g->glFinish();
        g->glReadPixels(16, 16, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, out_px);
        rc = 0;
    }

    g->glBindBuffer(GL_ARRAY_BUFFER, 0);
    g->glBindFramebuffer(GL_FRAMEBUFFER, 0);
    g->glDeleteFramebuffers(1, &fbo);
    g->glDeleteTextures(1, &dst_tex);
    g->glDeleteTextures(1, &yuv_tex);
    if (rimg != EGL_NO_IMAGE_KHR && g->eglDestroyImageKHR) g->eglDestroyImageKHR(g->dpy, rimg);
    if (g->eglDestroyImageKHR) g->eglDestroyImageKHR(g->dpy, img);
    close(rfd);
    return rc;
}

static int run_p2c_4_yuv_nv12_p010(p2c_gl_env_t *g) {
    static const char *vs_essl3 =
        "#version 300 es\n"
        "in vec2 aPos;\n"
        "out vec2 vUV;\n"
        "void main() {\n"
        "  vUV = aPos * 0.5 + 0.5;\n"
        "  gl_Position = vec4(aPos, 0.0, 1.0);\n"
        "}\n";
    static const char *fs_essl3 =
        "#version 300 es\n"
        "#extension GL_OES_EGL_image_external_essl3 : require\n"
        "precision mediump float;\n"
        "uniform samplerExternalOES uTex;\n"
        "in vec2 vUV;\n"
        "out vec4 fragColor;\n"
        "void main() {\n"
        "  fragColor = texture(uTex, vUV);\n"
        "}\n";
    static const char *vs_essl1 =
        "attribute vec2 aPos;\n"
        "varying vec2 vUV;\n"
        "void main() {\n"
        "  vUV = aPos * 0.5 + 0.5;\n"
        "  gl_Position = vec4(aPos, 0.0, 1.0);\n"
        "}\n";
    static const char *fs_essl1 =
        "#extension GL_OES_EGL_image_external : require\n"
        "precision mediump float;\n"
        "uniform samplerExternalOES uTex;\n"
        "varying vec2 vUV;\n"
        "void main() {\n"
        "  gl_FragColor = texture2D(uTex, vUV);\n"
        "}\n";

    GLuint prog = compile_gl_prog(g, vs_essl3, fs_essl3);
    if (!prog) prog = compile_gl_prog(g, vs_essl1, fs_essl1);
    if (!prog) {
        printf("P2C_4_YUV_IMPORT=FAIL external_oes_shader_compile\n");
        return 1;
    }

    const float tri[6] = { -1.0f, -1.0f,  3.0f, -1.0f,  -1.0f, 3.0f };
    GLuint vbo = 0;
    g->glGenBuffers(1, &vbo);
    g->glBindBuffer(GL_ARRAY_BUFFER, vbo);
    g->glBufferData(GL_ARRAY_BUFFER, (intptr_t)sizeof(tri), tri, GL_STATIC_DRAW);
    g->glBindBuffer(GL_ARRAY_BUFFER, 0);

    /* 1. NV12 64x64 (stride=64B, Y=64*64=4096B, UV=64*32=2048B, total=6144B) */
    int fd_nv12 = alloc_dmabuf_bytes(6144U);
    uint8_t px_nv12[4] = {0, 0, 0, 0};
    int rc_nv12 = -1;
    if (fd_nv12 >= 0) {
        dmabuf_cpu_sync(fd_nv12, DMA_BUF_SYNC_START, DMA_BUF_SYNC_WRITE);
        uint8_t *m = (uint8_t *)mmap(NULL, 6144U, PROT_READ | PROT_WRITE, MAP_SHARED, fd_nv12, 0);
        if (m != MAP_FAILED) {
            /* BT.601 pure green: Y=149, Cb=43, Cr=21 */
            memset(m, 149, 4096U);
            for (size_t i = 0; i < 2048U; i += 2U) {
                m[4096U + i] = 43U;
                m[4096U + i + 1U] = 21U;
            }
            munmap(m, 6144U);
        }
        dmabuf_cpu_sync(fd_nv12, DMA_BUF_SYNC_END, DMA_BUF_SYNC_WRITE);

        dijun_ohos_buffer_handle_t bh12;
        memset(&bh12, 0, sizeof(bh12));
        bh12.fd = fd_nv12;
        bh12.width = 64;
        bh12.height = 64;
        bh12.stride = 64;
        bh12.size = 6144;
        bh12.format = DIJUN_OHOS_FMT_YCBCR_420_SP;
        bh12.usage = DIJUN_HBM_USE_MEM_DMA | DIJUN_HBM_USE_HW_TEXTURE | DIJUN_HBM_USE_CPU_WRITE;
        rc_nv12 = sample_yuv_dmabuf_to_rgba(g, prog, vbo, &bh12, px_nv12);
        close(fd_nv12);
    }

    /* 2. P010 64x64 (stride=128B, Y=128*64=8192B, UV=128*32=4096B, total=12288B) */
    int fd_p010 = alloc_dmabuf_bytes(12288U);
    uint8_t px_p010[4] = {0, 0, 0, 0};
    int rc_p010 = -1;
    if (fd_p010 >= 0) {
        dmabuf_cpu_sync(fd_p010, DMA_BUF_SYNC_START, DMA_BUF_SYNC_WRITE);
        uint16_t *m = (uint16_t *)mmap(NULL, 12288U, PROT_READ | PROT_WRITE, MAP_SHARED, fd_p010, 0);
        if (m != MAP_FAILED) {
            /* 10-bit MSB-aligned [15:6] pure green: Y10=596, Cb10=172, Cr10=84 */
            for (size_t i = 0; i < 4096U; ++i) {
                m[i] = (uint16_t)(596U << 6);
            }
            for (size_t i = 0; i < 2048U; i += 2U) {
                m[4096U + i] = (uint16_t)(172U << 6);
                m[4096U + i + 1U] = (uint16_t)(84U << 6);
            }
            munmap(m, 12288U);
        }
        dmabuf_cpu_sync(fd_p010, DMA_BUF_SYNC_END, DMA_BUF_SYNC_WRITE);

        dijun_ohos_buffer_handle_t bhp;
        memset(&bhp, 0, sizeof(bhp));
        bhp.fd = fd_p010;
        bhp.width = 64;
        bhp.height = 64;
        bhp.stride = 128;
        bhp.size = 12288;
        bhp.format = DIJUN_OHOS_FMT_YCBCR_P010;
        bhp.usage = DIJUN_HBM_USE_MEM_DMA | DIJUN_HBM_USE_HW_TEXTURE | DIJUN_HBM_USE_CPU_WRITE;
        rc_p010 = sample_yuv_dmabuf_to_rgba(g, prog, vbo, &bhp, px_p010);
        close(fd_p010);
    }

    g->glDeleteBuffers(1, &vbo);
    g->glDeleteProgram(prog);

    int nv12_ok = (rc_nv12 == 0 && px_nv12[1] >= 180U && px_nv12[0] <= 80U && px_nv12[2] <= 80U && px_nv12[3] == 255U);
    int p010_ok = (rc_p010 == 0 && px_p010[1] >= 180U && px_p010[0] <= 80U && px_p010[2] <= 80U && px_p010[3] == 255U);
    int ok = nv12_ok && p010_ok;
    printf("P2C_4_YUV_IMPORT=%s nv12_rc=%d nv12=(%u,%u,%u,%u) p010_rc=%d p010=(%u,%u,%u,%u)\n",
           ok ? "PASS" : "FAIL",
           rc_nv12, px_nv12[0], px_nv12[1], px_nv12[2], px_nv12[3],
           rc_p010, px_p010[0], px_p010[1], px_p010[2], px_p010[3]);
    return ok ? 0 : 1;
}

/* =========================================================================
 * P2C-5: Dual-engine PanVK fallback parity in isolated child process
 * ========================================================================= */
static int run_p2c_5_panvk_child_body(void) {
    setenv("DIJUN_GPU_ENGINE", "panvk", 1);
    /* Prefer solidified /vendor/lib64/mali_hybris/fallback/ libraries before stock
     * passthrough paths so p2c_5 never self-recurses into dual wrappers. */
    if (access(DIJUN_EGL_FALLBACK_DEFAULT, R_OK) != 0) {
        const char *vfb = "/vendor/lib64/mali_hybris/fallback/libEGL_panvk_fallback.so";
        setenv("DIJUN_EGL_FALLBACK_PATH",
               access(vfb, R_OK) == 0 ? vfb : "/vendor/lib64/passthrough/libEGL_impl.so", 1);
    }
    if (access(DIJUN_GLESV2_FALLBACK_DEFAULT, R_OK) != 0) {
        const char *vfb = "/vendor/lib64/mali_hybris/fallback/libGLESv2_panvk_fallback.so";
        setenv("DIJUN_GLESV2_FALLBACK_PATH",
               access(vfb, R_OK) == 0 ? vfb : "/vendor/lib64/passthrough/libGLESv2_impl.so", 1);
    }
    if (access(DIJUN_GLESV3_FALLBACK_DEFAULT, R_OK) != 0) {
        const char *vfb = "/vendor/lib64/mali_hybris/fallback/libGLESv3_panvk_fallback.so";
        setenv("DIJUN_GLESV3_FALLBACK_PATH",
               access(vfb, R_OK) == 0 ? vfb : "/vendor/lib64/passthrough/libGLESv3_impl.so", 1);
    }
    if (access(DIJUN_VK_FALLBACK_DEFAULT, R_OK) != 0) {
        const char *vfb = "/vendor/lib64/mali_hybris/fallback/libvulkan_panfrost_fallback.so";
        setenv("DIJUN_VK_FALLBACK_PATH",
               access(vfb, R_OK) == 0 ? vfb : "/vendor/lib64/libvulkan_panfrost.so", 1);
    }

    dijun_router_decision_t dec;
    dijun_router_eval(NULL, NULL, &dec);
    if (dec.selected_engine != DIJUN_ENGINE_PANVK_FALLBACK) {
        printf("P2C_5_PANVK_FALLBACK=FAIL router_engine=%s\n",
               dijun_router_engine_name(dec.selected_engine));
        return 1;
    }

    char dir[512], vk_p[640], egl_p[640];
    get_hybris_lib_dir(dir, sizeof(dir));
    snprintf(vk_p, sizeof(vk_p), "%s/libvulkan_dijun_dual.so", dir);
    snprintf(egl_p, sizeof(egl_p), "%s/libEGL_dijun_dual.so", dir);

    void *vk_so = dlopen(vk_p, RTLD_NOW | RTLD_LOCAL);
    void *egl_so = dlopen(egl_p, RTLD_NOW | RTLD_LOCAL);
    if (!vk_so || !egl_so) {
        printf("P2C_5_PANVK_FALLBACK=FAIL dlopen vk=%p egl=%p err=%s\n",
               vk_so, egl_so, dlerror());
        return 1;
    }

    typedef VkResult (*pfn_neg)(uint32_t *);
    typedef PFN_vkVoidFunction (*pfn_gipa)(VkInstance, const char *);
    pfn_neg fn_neg = (pfn_neg)dlsym(vk_so, "vk_icdNegotiateLoaderICDInterfaceVersion");
    pfn_gipa fn_gipa = (pfn_gipa)dlsym(vk_so, "vk_icdGetInstanceProcAddr");
    if (!fn_neg || !fn_gipa) {
        printf("P2C_5_PANVK_FALLBACK=FAIL missing_vk_icd\n");
        return 1;
    }

    uint32_t ver = 5U;
    VkResult vrc = fn_neg(&ver);
    char panvk_dev[256] = "none";
    if (vrc == VK_SUCCESS) {
        typedef VkResult (*pfn_ci)(const vk_inst_ci_t *, const void *, VkInstance *);
        typedef void (*pfn_di)(VkInstance, const void *);
        typedef VkResult (*pfn_epd)(VkInstance, uint32_t *, VkPhysicalDevice *);
        typedef void (*pfn_gpp)(VkPhysicalDevice, vk_phys_dev_props_t *);
        pfn_ci ci = (pfn_ci)fn_gipa(NULL, "vkCreateInstance");
        vk_app_info_t app = { 0, 0, NULL, "p2c5_panvk", 1U, "panvk", 1U, VK_MAKE_VER(1, 1, 0), 0 };
        vk_inst_ci_t ici = { 1, 0, NULL, 0U, &app, 0U, NULL, 0U, NULL };
        VkInstance inst = NULL;
        if (ci && ci(&ici, NULL, &inst) == VK_SUCCESS && inst) {
            pfn_epd epd = (pfn_epd)fn_gipa(inst, "vkEnumeratePhysicalDevices");
            pfn_gpp gpp = (pfn_gpp)fn_gipa(inst, "vkGetPhysicalDeviceProperties");
            pfn_di di = (pfn_di)fn_gipa(inst, "vkDestroyInstance");
            uint32_t cnt = 0;
            VkPhysicalDevice pds[4] = {0};
            if (epd && epd(inst, &cnt, NULL) == VK_SUCCESS && cnt > 0U) {
                if (cnt > 4U) cnt = 4U;
                if (epd(inst, &cnt, pds) == VK_SUCCESS && gpp) {
                    vk_phys_dev_props_t pr;
                    memset(&pr, 0, sizeof(pr));
                    gpp(pds[0], &pr);
                    snprintf(panvk_dev, sizeof(panvk_dev), "%s", pr.deviceName);
                }
            }
            if (di) di(inst, NULL);
        }
    }

    /* Exercise libEGL_dijun_dual.so fallback dispatch cleanly without crash */
    typedef EGLDisplay (*pfn_gd)(EGLNativeDisplayType);
    typedef EGLBoolean (*pfn_init)(EGLDisplay, EGLint *, EGLint *);
    typedef EGLBoolean (*pfn_term)(EGLDisplay);
    pfn_gd egd = (pfn_gd)dlsym(egl_so, "eglGetDisplay");
    pfn_init einit = (pfn_init)dlsym(egl_so, "eglInitialize");
    pfn_term eterm = (pfn_term)dlsym(egl_so, "eglTerminate");
    int egl_dispatched = 0;
    if (egd && einit) {
        EGLDisplay d = egd(EGL_DEFAULT_DISPLAY);
        egl_dispatched = 1;
        if (d != EGL_NO_DISPLAY) {
            EGLint maj = 0, min = 0;
            if (einit(d, &maj, &min) && eterm) {
                eterm(d);
            }
        }
    }

    int ok = (vrc == VK_SUCCESS && egl_dispatched && strcmp(panvk_dev, "none") != 0);
    printf("P2C_5_PANVK_FALLBACK=%s engine=%s vk_dev=\"%s\" egl_dispatch=%d\n",
           ok ? "PASS" : "FAIL",
           dijun_router_engine_name(dec.selected_engine),
           panvk_dev, egl_dispatched);
    return ok ? 0 : 1;
}

static int run_p2c_5_panvk_isolated(const char *self_exe) {
    pid_t pid = fork();
    if (pid < 0) {
        printf("P2C_5_PANVK_FALLBACK=FAIL fork_errno=%d\n", errno);
        return 1;
    }
    if (pid == 0) {
        const char *exe = (self_exe && self_exe[0]) ? self_exe : "/proc/self/exe";
        char *const args[] = { (char *)exe, (char *)"--mode=p2c-5-child", NULL };
        execve("/proc/self/exe", args, environ);
        if (self_exe && self_exe[0]) {
            execve(self_exe, args, environ);
        }
        _exit(run_p2c_5_panvk_child_body());
    }
    int status = 0;
    if (waitpid(pid, &status, 0) < 0) {
        printf("P2C_5_PANVK_FALLBACK=FAIL waitpid\n");
        return 1;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        printf("P2C_5_PANVK_FALLBACK=FAIL child_status=0x%x\n", status);
        return 1;
    }
    return 0;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    const char *mode = "all";
    for (int i = 1; i < argc; ++i) {
        if (strncmp(argv[i], "--mode=", 7) == 0) {
            mode = argv[i] + 7;
        }
    }

    if (strcmp(mode, "p2c-5-child") == 0) {
        return run_p2c_5_panvk_child_body();
    }

    int rc = 0;
    if (strcmp(mode, "p2c-1") == 0 || strcmp(mode, "all") == 0) {
        if (run_p2c_1_vulkan_submit() != 0) rc = 1;
    }

    if (strcmp(mode, "p2c-2") == 0 || strcmp(mode, "p2c-3") == 0 ||
        strcmp(mode, "p2c-4") == 0 || strcmp(mode, "all") == 0) {
        p2c_gl_env_t gl;
        if (init_p2c_gl_env(&gl) != 0) {
            printf("P2C_GL_ENV=FAIL init_failed\n");
            rc = 1;
        } else {
            if (strcmp(mode, "p2c-2") == 0 || strcmp(mode, "all") == 0) {
                if (run_p2c_2_dmabuf_eglimage_green(&gl) != 0) rc = 1;
            }
            if (strcmp(mode, "p2c-3") == 0 || strcmp(mode, "all") == 0) {
                if (run_p2c_3_swapchain_blue(&gl) != 0) rc = 1;
            }
            if (strcmp(mode, "p2c-4") == 0 || strcmp(mode, "all") == 0) {
                if (run_p2c_4_yuv_nv12_p010(&gl) != 0) rc = 1;
            }
            fini_p2c_gl_env(&gl);
        }
    }

    if (strcmp(mode, "p2c-5") == 0 || strcmp(mode, "all") == 0) {
        if (run_p2c_5_panvk_isolated(argc > 0 ? argv[0] : NULL) != 0) rc = 1;
    }

    printf("STAGE_P2C_SUMMARY=%s\n", rc == 0 ? "ALL_PASS" : "FAIL");
    return rc;
}
