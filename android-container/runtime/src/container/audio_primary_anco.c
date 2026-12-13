/* SPDX-License-Identifier: Apache-2.0
 * audio_primary_anco.c - Container Android Bionic ARM64 Full-Duplex
 * Primary Audio HAL (/vendor/lib64/hw/audio.primary.anco.so):
 *   - Playback SPSC 48kHz stereo S16_LE PCM (240 frames = 5ms);
 *   - On-demand Microphone Capture SPSC: sends W48_AUDIO_CMD_MIC_START ONLY when
 *     an Android app reads audio input, and sends W48_AUDIO_CMD_MIC_STOP IMMEDIATELY
 *     on standby/close (zero background microphone occupation!);
 *   - <10ms Ring-0 Call Preemption mute/silence awareness.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "w45_anco_gms.h"

#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define HARDWARE_MODULE_TAG              0x544D5748u
#define HARDWARE_DEVICE_TAG              0x54445748u
#define AUDIO_HARDWARE_MODULE_ID_PRIMARY "audio.primary"
#define AUDIO_HARDWARE_INTERFACE         "audio_hw_if"
#define AUDIO_FORMAT_PCM_16_BIT          0x1u
#define AUDIO_CHANNEL_OUT_STEREO         0x3u
#define AUDIO_CHANNEL_IN_STEREO          0xCu

struct hw_module_t;
struct hw_device_t;
struct anco_audio_device;

typedef struct hw_module_methods_t {
    int (*open)(const struct hw_module_t *module, const char *id, struct hw_device_t **device);
} hw_module_methods_t;

typedef struct hw_module_t {
    uint32_t tag;
    uint16_t module_api_version;
    uint16_t hal_api_version;
    const char *id;
    const char *name;
    const char *author;
    hw_module_methods_t *methods;
    void *dso;
    uint64_t reserved[32 - 7];
} hw_module_t;

typedef struct hw_device_t {
    uint32_t tag;
    uint32_t version;
    hw_module_t *module;
    uint64_t reserved[12];
    int (*close)(struct hw_device_t *device);
} hw_device_t;

typedef struct anco_stream_out {
    uint32_t (*get_sample_rate)(const struct anco_stream_out *stream);
    int (*set_sample_rate)(struct anco_stream_out *stream, uint32_t rate);
    size_t (*get_buffer_size)(const struct anco_stream_out *stream);
    uint32_t (*get_channels)(const struct anco_stream_out *stream);
    uint32_t (*get_format)(const struct anco_stream_out *stream);
    int (*set_format)(struct anco_stream_out *stream, uint32_t format);
    int (*standby)(struct anco_stream_out *stream);
    int (*dump)(const struct anco_stream_out *stream, int fd);
    uint32_t (*get_latency)(const struct anco_stream_out *stream);
    ssize_t (*write)(struct anco_stream_out *stream, const void *buffer, size_t bytes);
    struct anco_audio_device *adev;
    bool in_standby;
} anco_stream_out_t;

typedef struct anco_stream_in {
    uint32_t (*get_sample_rate)(const struct anco_stream_in *stream);
    int (*set_sample_rate)(struct anco_stream_in *stream, uint32_t rate);
    size_t (*get_buffer_size)(const struct anco_stream_in *stream);
    uint32_t (*get_channels)(const struct anco_stream_in *stream);
    uint32_t (*get_format)(const struct anco_stream_in *stream);
    int (*set_format)(struct anco_stream_in *stream, uint32_t format);
    int (*standby)(struct anco_stream_in *stream);
    int (*dump)(const struct anco_stream_in *stream, int fd);
    ssize_t (*read)(struct anco_stream_in *stream, void *buffer, size_t bytes);
    uint32_t (*get_input_frames_lost)(struct anco_stream_in *stream);
    struct anco_audio_device *adev;
    bool mic_started;
} anco_stream_in_t;

typedef struct anco_audio_device {
    hw_device_t common;
    int (*init_check)(const struct anco_audio_device *dev);
    int (*set_voice_volume)(struct anco_audio_device *dev, float volume);
    int (*set_master_volume)(struct anco_audio_device *dev, float volume);
    int (*set_mode)(struct anco_audio_device *dev, int mode);
    int (*set_mic_mute)(struct anco_audio_device *dev, bool state);
    int (*get_mic_mute)(const struct anco_audio_device *dev, bool *state);
    int (*open_output_stream)(struct anco_audio_device *dev, int handle, uint32_t devices,
                              uint32_t flags, void *config, anco_stream_out_t **stream_out,
                              const char *address);
    void (*close_output_stream)(struct anco_audio_device *dev, anco_stream_out_t *stream);
    int (*open_input_stream)(struct anco_audio_device *dev, int handle, uint32_t devices,
                             void *config, anco_stream_in_t **stream_in, uint32_t flags,
                             const char *address, int source);
    void (*close_input_stream)(struct anco_audio_device *dev, anco_stream_in_t *stream);
    pthread_mutex_t lock;
    int sock_fd;
    int mem_fd;
    int evt_fd;
    w45_audio_shm_ring_t *shm;
    uint32_t active_mic_streams;
    bool mic_muted;
} anco_audio_device_t;

static void adev_ensure_connected_locked(anco_audio_device_t *adev) {
    if (adev->sock_fd >= 0 && adev->shm != NULL) return;
    if (adev->shm == NULL) {
        adev->mem_fd = memfd_create("anco_hal_pcm", MFD_CLOEXEC);
        adev->evt_fd = eventfd(0u, EFD_CLOEXEC | EFD_NONBLOCK);
        if (adev->mem_fd >= 0 && adev->evt_fd >= 0 &&
            ftruncate(adev->mem_fd, (off_t)sizeof(w45_audio_shm_ring_t)) == 0) {
            void *mp = mmap(NULL, sizeof(w45_audio_shm_ring_t),
                            PROT_READ | PROT_WRITE, MAP_SHARED, adev->mem_fd, 0);
            if (mp != MAP_FAILED) {
                adev->shm = (w45_audio_shm_ring_t *)mp;
                (void)w45_audio_shm_init(adev->shm);
            }
        }
    }
    if (!adev->shm) return;

    const char *sp = getenv("ANCO_AUDIO_SOCK");
    if (!sp || !sp[0]) sp = W45_CONT_AUDIO_SOCK_PATH;
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) return;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, sp, sizeof(addr.sun_path) - 1u);
    if (connect(fd, (const struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return;
    }

    w45_audio_wire_msg_t reg, rep;
    memset(&reg, 0, sizeof(reg));
    reg.magic = W45_AUDIO_MAGIC;
    reg.cmd = W45_AUDIO_CMD_REGISTER_RING;
    reg.stream_usage = 1u;
    reg.sample_rate = W45_AUDIO_SAMPLE_RATE;
    reg.channels = W45_AUDIO_CHANNELS;
    reg.period_frames = W45_AUDIO_PERIOD_FRAMES;
    reg.ring_frames = W45_AUDIO_RING_FRAMES;
    if (w45_audio_send_ctrl(fd, &reg, adev->mem_fd, adev->evt_fd) != ANCO_OK ||
        w45_audio_recv_ctrl(fd, &rep, NULL, NULL) != ANCO_OK) {
        close(fd);
        return;
    }
    adev->sock_fd = fd;
}

static void adev_send_simple_cmd_locked(anco_audio_device_t *adev, uint16_t cmd, uint16_t usage) {
    if (adev->sock_fd < 0) return;
    w45_audio_wire_msg_t msg, rep;
    memset(&msg, 0, sizeof(msg));
    msg.magic = W45_AUDIO_MAGIC;
    msg.cmd = cmd;
    msg.stream_usage = usage;
    if (w45_audio_send_ctrl(adev->sock_fd, &msg, -1, -1) != ANCO_OK ||
        w45_audio_recv_ctrl(adev->sock_fd, &rep, NULL, NULL) != ANCO_OK) {
        close(adev->sock_fd);
        adev->sock_fd = -1;
    }
}

static uint32_t out_get_sample_rate(const anco_stream_out_t *s) { (void)s; return W45_AUDIO_SAMPLE_RATE; }
static int out_set_sample_rate(anco_stream_out_t *s, uint32_t r) { (void)s; return (r == W45_AUDIO_SAMPLE_RATE) ? 0 : -ENOSYS; }
static size_t out_get_buffer_size(const anco_stream_out_t *s) { (void)s; return W45_AUDIO_PERIOD_BYTES; }
static uint32_t out_get_channels(const anco_stream_out_t *s) { (void)s; return AUDIO_CHANNEL_OUT_STEREO; }
static uint32_t out_get_format(const anco_stream_out_t *s) { (void)s; return AUDIO_FORMAT_PCM_16_BIT; }
static int out_set_format(anco_stream_out_t *s, uint32_t f) { (void)s; return (f == AUDIO_FORMAT_PCM_16_BIT) ? 0 : -ENOSYS; }
static uint32_t out_get_latency(const anco_stream_out_t *s) { (void)s; return 10u; }
static int out_dump(const anco_stream_out_t *s, int fd) { (void)s; (void)fd; return 0; }

static int out_standby(anco_stream_out_t *s) {
    if (!s || !s->adev) return -EINVAL;
    pthread_mutex_lock(&s->adev->lock);
    if (!s->in_standby) {
        adev_send_simple_cmd_locked(s->adev, W45_AUDIO_CMD_STANDBY, 1u);
    }
    s->in_standby = true;
    pthread_mutex_unlock(&s->adev->lock);
    return 0;
}

static ssize_t out_write(anco_stream_out_t *s, const void *buffer, size_t bytes) {
    if (!s || !s->adev || !buffer || bytes == 0) return -EINVAL;
    size_t frames = bytes / W45_AUDIO_BYTES_PER_FRAME;
    pthread_mutex_lock(&s->adev->lock);
    adev_ensure_connected_locked(s->adev);
    if (s->in_standby) {
        adev_send_simple_cmd_locked(s->adev, W45_AUDIO_CMD_START, 1u);
        s->in_standby = false;
    }
    if (s->adev->shm && s->adev->evt_fd >= 0 && !w48_audio_is_call_preempted(s->adev->shm)) {
        size_t wr = w45_audio_ring_write_frames(s->adev->shm, (const int16_t *)buffer, frames);
        if (wr > 0) {
            uint64_t one = 1ull;
            (void)write(s->adev->evt_fd, &one, sizeof(one));
        }
    }
    pthread_mutex_unlock(&s->adev->lock);

    uint64_t sleep_us = ((uint64_t)frames * 1000000ull) / W45_AUDIO_SAMPLE_RATE;
    if (sleep_us > 0 && sleep_us <= 50000ull) {
        usleep((useconds_t)sleep_us);
    }
    return (ssize_t)bytes;
}

static uint32_t in_get_sample_rate(const anco_stream_in_t *s) { (void)s; return W45_AUDIO_SAMPLE_RATE; }
static int in_set_sample_rate(anco_stream_in_t *s, uint32_t r) { (void)s; return (r == W45_AUDIO_SAMPLE_RATE) ? 0 : -ENOSYS; }
static size_t in_get_buffer_size(const anco_stream_in_t *s) { (void)s; return W45_AUDIO_PERIOD_BYTES; }
static uint32_t in_get_channels(const anco_stream_in_t *s) { (void)s; return AUDIO_CHANNEL_IN_STEREO; }
static uint32_t in_get_format(const anco_stream_in_t *s) { (void)s; return AUDIO_FORMAT_PCM_16_BIT; }
static int in_set_format(anco_stream_in_t *s, uint32_t f) { (void)s; return (f == AUDIO_FORMAT_PCM_16_BIT) ? 0 : -ENOSYS; }
static int in_dump(const anco_stream_in_t *s, int fd) { (void)s; (void)fd; return 0; }
static uint32_t in_get_frames_lost(anco_stream_in_t *s) { (void)s; return 0u; }

static int in_standby(anco_stream_in_t *s) {
    if (!s || !s->adev) return -EINVAL;
    pthread_mutex_lock(&s->adev->lock);
    if (s->mic_started) {
        s->mic_started = false;
        if (s->adev->active_mic_streams > 0u) s->adev->active_mic_streams--;
        if (s->adev->active_mic_streams == 0u) {
            if (s->adev->shm) {
                atomic_store_explicit(&s->adev->shm->mic_capture_active, 0u, memory_order_release);
            }
            adev_send_simple_cmd_locked(s->adev, W48_AUDIO_CMD_MIC_STOP, 4u);
        }
    }
    pthread_mutex_unlock(&s->adev->lock);
    return 0;
}

static ssize_t in_read(anco_stream_in_t *s, void *buffer, size_t bytes) {
    if (!s || !s->adev || !buffer || bytes == 0) return -EINVAL;
    memset(buffer, 0, bytes);
    size_t frames = bytes / W45_AUDIO_BYTES_PER_FRAME;

    pthread_mutex_lock(&s->adev->lock);
    adev_ensure_connected_locked(s->adev);
    bool muted_or_preempt = s->adev->mic_muted ||
                            (s->adev->shm && w48_audio_is_call_preempted(s->adev->shm));
    if (!muted_or_preempt && !s->mic_started) {
        s->mic_started = true;
        s->adev->active_mic_streams++;
        if (s->adev->active_mic_streams == 1u) {
            if (s->adev->shm) {
                atomic_store_explicit(&s->adev->shm->mic_capture_active, 1u, memory_order_release);
            }
            adev_send_simple_cmd_locked(s->adev, W48_AUDIO_CMD_MIC_START, 4u);
        }
    }
    if (!muted_or_preempt && s->adev->shm) {
        (void)w48_audio_cap_read_frames(s->adev->shm, (int16_t *)buffer, frames);
    }
    pthread_mutex_unlock(&s->adev->lock);

    uint64_t sleep_us = ((uint64_t)frames * 1000000ull) / W45_AUDIO_SAMPLE_RATE;
    if (sleep_us > 0 && sleep_us <= 50000ull) {
        usleep((useconds_t)sleep_us);
    }
    return (ssize_t)bytes;
}

static int adev_init_check(const anco_audio_device_t *dev) { (void)dev; return 0; }
static int adev_set_voice_volume(anco_audio_device_t *dev, float v) { (void)dev; (void)v; return 0; }
static int adev_set_master_volume(anco_audio_device_t *dev, float v) { (void)dev; (void)v; return 0; }
static int adev_set_mode(anco_audio_device_t *dev, int m) { (void)dev; (void)m; return 0; }
static int adev_set_mic_mute(anco_audio_device_t *dev, bool st) { dev->mic_muted = st; return 0; }
static int adev_get_mic_mute(const anco_audio_device_t *dev, bool *st) { if (st) *st = dev->mic_muted; return 0; }

static int adev_open_output_stream(anco_audio_device_t *dev, int handle, uint32_t devices,
                                   uint32_t flags, void *config, anco_stream_out_t **stream_out,
                                   const char *address) {
    (void)handle; (void)devices; (void)flags; (void)config; (void)address;
    if (!dev || !stream_out) return -EINVAL;
    anco_stream_out_t *s = (anco_stream_out_t *)calloc(1, sizeof(*s));
    if (!s) return -ENOMEM;
    s->adev = dev;
    s->in_standby = true;
    s->get_sample_rate = out_get_sample_rate;
    s->set_sample_rate = out_set_sample_rate;
    s->get_buffer_size = out_get_buffer_size;
    s->get_channels = out_get_channels;
    s->get_format = out_get_format;
    s->set_format = out_set_format;
    s->standby = out_standby;
    s->dump = out_dump;
    s->get_latency = out_get_latency;
    s->write = out_write;
    *stream_out = s;
    return 0;
}

static void adev_close_output_stream(anco_audio_device_t *dev, anco_stream_out_t *s) {
    (void)dev;
    if (!s) return;
    (void)out_standby(s);
    free(s);
}

static int adev_open_input_stream(anco_audio_device_t *dev, int handle, uint32_t devices,
                                  void *config, anco_stream_in_t **stream_in, uint32_t flags,
                                  const char *address, int source) {
    (void)handle; (void)devices; (void)config; (void)flags; (void)address; (void)source;
    if (!dev || !stream_in) return -EINVAL;
    anco_stream_in_t *s = (anco_stream_in_t *)calloc(1, sizeof(*s));
    if (!s) return -ENOMEM;
    s->adev = dev;
    s->mic_started = false;
    s->get_sample_rate = in_get_sample_rate;
    s->set_sample_rate = in_set_sample_rate;
    s->get_buffer_size = in_get_buffer_size;
    s->get_channels = in_get_channels;
    s->get_format = in_get_format;
    s->set_format = in_set_format;
    s->standby = in_standby;
    s->dump = in_dump;
    s->read = in_read;
    s->get_input_frames_lost = in_get_frames_lost;
    *stream_in = s;
    return 0;
}

static void adev_close_input_stream(anco_audio_device_t *dev, anco_stream_in_t *s) {
    (void)dev;
    if (!s) return;
    (void)in_standby(s);
    free(s);
}

static int adev_close(hw_device_t *device) {
    anco_audio_device_t *adev = (anco_audio_device_t *)device;
    if (!adev) return 0;
    pthread_mutex_lock(&adev->lock);
    if (adev->active_mic_streams > 0u) {
        adev->active_mic_streams = 0u;
        adev_send_simple_cmd_locked(adev, W48_AUDIO_CMD_MIC_STOP, 4u);
    }
    if (adev->shm) munmap(adev->shm, sizeof(*adev->shm));
    if (adev->sock_fd >= 0) close(adev->sock_fd);
    if (adev->mem_fd >= 0) close(adev->mem_fd);
    if (adev->evt_fd >= 0) close(adev->evt_fd);
    pthread_mutex_unlock(&adev->lock);
    pthread_mutex_destroy(&adev->lock);
    free(adev);
    return 0;
}

__attribute__((visibility("default")))
int dijun_anco_audio_hal_open(const hw_module_t *module, const char *name, hw_device_t **device) {
    if (!name || strcmp(name, AUDIO_HARDWARE_INTERFACE) != 0 || !device) return -EINVAL;
    anco_audio_device_t *adev = (anco_audio_device_t *)calloc(1, sizeof(*adev));
    if (!adev) return -ENOMEM;
    pthread_mutex_init(&adev->lock, NULL);
    adev->sock_fd = -1;
    adev->mem_fd = -1;
    adev->evt_fd = -1;
    adev->common.tag = HARDWARE_DEVICE_TAG;
    adev->common.version = 0x0200u;
    adev->common.module = (hw_module_t *)module;
    adev->common.close = adev_close;
    adev->init_check = adev_init_check;
    adev->set_voice_volume = adev_set_voice_volume;
    adev->set_master_volume = adev_set_master_volume;
    adev->set_mode = adev_set_mode;
    adev->set_mic_mute = adev_set_mic_mute;
    adev->get_mic_mute = adev_get_mic_mute;
    adev->open_output_stream = adev_open_output_stream;
    adev->close_output_stream = adev_close_output_stream;
    adev->open_input_stream = adev_open_input_stream;
    adev->close_input_stream = adev_close_input_stream;
    *device = &adev->common;
    return 0;
}

static hw_module_methods_t g_hal_methods = {
    .open = dijun_anco_audio_hal_open,
};

__attribute__((visibility("default"), used))
hw_module_t HMI = {
    .tag = HARDWARE_MODULE_TAG,
    .module_api_version = 0x0200u,
    .hal_api_version = 0x0100u,
    .id = AUDIO_HARDWARE_MODULE_ID_PRIMARY,
    .name = "Dijun AnCo 48kHz Full-Duplex SPSC Primary Audio HAL",
    .author = "Dijun Research",
    .methods = &g_hal_methods,
};
