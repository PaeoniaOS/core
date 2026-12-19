/* SPDX-License-Identifier: Apache-2.0 */
#include <atomic>
#include <cstdint>
#include <cstddef>
#include <cstring>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <type_traits>
#include <vector>

#include "dijun_host_shim_abi.h"

/* Host pure-C callbacks registered by loader right after loading this DSO */
static dijun_host_shim_callbacks_t g_host_cbs = {};
static std::atomic<int> g_cbs_bound{0};

extern "C" int dijun_bionic_shim_bind_callbacks(const dijun_host_shim_callbacks_t *cbs) {
    if (!cbs || cbs->struct_size < sizeof(dijun_host_shim_callbacks_t)) {
        return -1;
    }
    g_host_cbs = *cbs;
    g_cbs_bound.store(1, std::memory_order_release);
    return 0;
}

/* Native C/NDK ABI structs expected by libGLES_mali.so (API 35) */
struct native_handle {
    int version;
    int numFds;
    int numInts;
    int data[0];
};

namespace ndk {
class SpAIBinder {
public:
    void *mBinder;
    SpAIBinder() : mBinder(nullptr) {}
    explicit SpAIBinder(void *b) : mBinder(b) {}
    ~SpAIBinder() { mBinder = nullptr; }
    void *get() const { return mBinder; }
};

class ScopedAStatus {
public:
    void *mStatus;
    ScopedAStatus() : mStatus(nullptr) {}
    explicit ScopedAStatus(void *s) : mStatus(s) {}
    ~ScopedAStatus() { mStatus = nullptr; }
};
static_assert(sizeof(ScopedAStatus) == 8, "ScopedAStatus must be 8B");
static_assert(!std::is_trivially_destructible<ScopedAStatus>::value,
              "ScopedAStatus must be non-trivially destructible for ARM64 x8 sret ABI");
} // namespace ndk

/* Keep non-null sentinel pointer so Mali's `cbz x0` + AStatus_isOk/delete pass cleanly */
static int g_ok_status_tag = 0x4f4b5354; /* 'OKST' */

namespace aidl {
namespace android {
namespace hardware {
namespace graphics {
namespace common {

enum class Dataspace : int32_t {
    UNKNOWN = 0,
    SRGB = 0x08810000,
};

struct Rect {
    int32_t left = 0;
    int32_t top = 0;
    int32_t right = 0;
    int32_t bottom = 0;
};
static_assert(sizeof(Rect) == 16, "AIDL Rect must be 16B");

struct ExtendableType {
    std::string name;
    int64_t value = 0;
};
#ifdef _LIBCPP_VERSION
static_assert(sizeof(ExtendableType) == 32, "AIDL ExtendableType must be 32B");
#endif

struct PlaneLayoutComponent {
    ExtendableType type;
    int64_t offsetInBits = 0;
    int64_t sizeInBits = 0;
};
#ifdef _LIBCPP_VERSION
static_assert(sizeof(PlaneLayoutComponent) == 48, "AIDL PlaneLayoutComponent must be 48B");
#endif

struct PlaneLayout {
    std::vector<PlaneLayoutComponent> components;
    int64_t offsetInBytes = 0;
    int64_t sampleIncrementInBits = 0;
    int64_t strideInBytes = 0;
    int64_t widthInSamples = 0;
    int64_t heightInSamples = 0;
    int64_t totalSizeInBytes = 0;
    int64_t horizontalSubsampling = 0;
    int64_t verticalSubsampling = 0;
};
static_assert(sizeof(PlaneLayout) == 0x58, "AIDL PlaneLayout must be 88B (0x58)");

} // namespace common

namespace allocator {

/* Exact vtable alignment verified against libGLES_mali.so 0x10863d8 (+0x48) & 0x1096568 (+0x50):
 *  slot 0 (+0x00): complete dtor
 *  slot 1 (+0x08): deleting dtor
 *  slot 2 (+0x10)..slot 8 (+0x40): 7 base ICInterface/IInterface slots
 *  slot 9 (+0x48): getIMapperLibrarySuffix(std::string*)
 *  slot 10(+0x50): getInterfaceVersion(int32_t*)
 *  slot 11(+0x58): getInterfaceHash(std::string*) */
class IAllocator {
public:
    static const char *descriptor;
    static std::shared_ptr<IAllocator> fromBinder(const ndk::SpAIBinder &binder);

    virtual ~IAllocator();
    virtual void _ic_pad0() {}
    virtual void _ic_pad1() {}
    virtual void _ic_pad2() {}
    virtual void _ic_pad3() {}
    virtual void _ic_pad4() {}
    virtual void _ic_pad5() {}
    virtual void _ic_pad6() {}
    virtual ndk::ScopedAStatus getIMapperLibrarySuffix(std::string *_aidl_return) = 0;
    virtual ndk::ScopedAStatus getInterfaceVersion(int32_t *_aidl_return) = 0;
    virtual ndk::ScopedAStatus getInterfaceHash(std::string *_aidl_return) = 0;
};

IAllocator::~IAllocator() = default;

const char *IAllocator::descriptor = "android.hardware.graphics.allocator.IAllocator";

class DijunAllocator final : public IAllocator {
public:
    ndk::ScopedAStatus getIMapperLibrarySuffix(std::string *_aidl_return) override {
        if (_aidl_return) {
            *_aidl_return = "dijun";
        }
        return ndk::ScopedAStatus(&g_ok_status_tag);
    }
    ndk::ScopedAStatus getInterfaceVersion(int32_t *_aidl_return) override {
        if (_aidl_return) {
            *_aidl_return = 2;
        }
        return ndk::ScopedAStatus(&g_ok_status_tag);
    }
    ndk::ScopedAStatus getInterfaceHash(std::string *_aidl_return) override {
        if (_aidl_return) {
            *_aidl_return = "notfrozen";
        }
        return ndk::ScopedAStatus(&g_ok_status_tag);
    }
};

std::shared_ptr<IAllocator> IAllocator::fromBinder(const ndk::SpAIBinder &binder) {
    (void)binder;
    static auto inst = std::make_shared<DijunAllocator>();
    return inst;
}

} // namespace allocator
} // namespace graphics
} // namespace hardware
} // namespace android
} // namespace aidl

namespace android {

/* Non-virtual base whose ABI size/decStrong match libGLES_mali.so `_ZNK7android7RefBase9decStrongEPKv` */
class RefBase {
public:
    mutable std::atomic<int32_t> mStrong{1};
    void decStrong(const void *id) const;
};

void RefBase::decStrong(const void *id) const {
    (void)id;
}

/* Non-trivial sp<T> so ARM64 C++ ABI returns in x8 indirect register as verified at Mali 0x108a8cc */
template <typename T>
struct sp {
    T *m_ptr;
    sp() : m_ptr(nullptr) {}
    explicit sp(T *p) : m_ptr(p) {}
    sp(const sp &o) : m_ptr(o.m_ptr) {}
    ~sp() { m_ptr = nullptr; }
    T *get() const { return m_ptr; }
};
static_assert(sizeof(sp<void>) == 8, "sp<T> must be 8B");

namespace base {

/* Offset +0x00 MUST be std::string for Mali 0x1084118 inline __cxa_atexit destructor! */
class CachedProperty {
public:
    std::string prop_name_;
    std::string cached_value_;
    bool initialized_ = false;
    char reserve_[8] = {};

    explicit CachedProperty(const char *property_name);
    const char *Get(bool *changed = nullptr);
};
static_assert(offsetof(CachedProperty, prop_name_) == 0, "prop_name_ must start at +0x00");
static_assert(sizeof(CachedProperty) <= 0x98, "CachedProperty fits inside Mali 0x98 global slot");

CachedProperty::CachedProperty(const char *property_name)
    : prop_name_(property_name ? property_name : "") {
    if (g_cbs_bound.load(std::memory_order_acquire) && g_host_cbs.get_system_prop && !prop_name_.empty()) {
        char buf[128] = {};
        if (g_host_cbs.get_system_prop(prop_name_.c_str(), buf, sizeof(buf)) >= 0) {
            cached_value_ = buf;
            initialized_ = true;
        }
    }
}

const char *CachedProperty::Get(bool *changed) {
    char buf[128] = {};
    int rc = -1;
    if (g_cbs_bound.load(std::memory_order_acquire) && g_host_cbs.get_system_prop && !prop_name_.empty()) {
        rc = g_host_cbs.get_system_prop(prop_name_.c_str(), buf, sizeof(buf));
    }
    std::string next = (rc >= 0) ? buf : "";
    bool diff = !initialized_ || (next != cached_value_);
    if (diff) {
        cached_value_ = next;
        initialized_ = true;
    }
    if (changed) {
        *changed = diff;
    }
    return cached_value_.c_str();
}

} // namespace base

namespace hardware {

/* Verified 16B hidl_vec layout from Mali 0x108b99c & 0x108ce7c */
template <typename T>
struct hidl_vec {
    T       *mBuffer;
    uint32_t mSize;
    bool     mOwnsBuffer;
    uint8_t  _pad[3];

    hidl_vec() : mBuffer(nullptr), mSize(0), mOwnsBuffer(false), _pad{0, 0, 0} {}
    ~hidl_vec() {
        if (mOwnsBuffer && mBuffer) {
            delete[] mBuffer;
        }
        mBuffer = nullptr;
        mSize = 0;
        mOwnsBuffer = false;
    }
    void setTo(const uint8_t *src, size_t n) {
        if (mOwnsBuffer && mBuffer) {
            delete[] mBuffer;
        }
        if (n == 0) {
            mBuffer = nullptr;
            mSize = 0;
            mOwnsBuffer = true;
            return;
        }
        mBuffer = new T[n];
        std::memcpy(mBuffer, src, n * sizeof(T));
        mSize = static_cast<uint32_t>(n);
        mOwnsBuffer = true;
    }
};
static_assert(sizeof(hidl_vec<uint8_t>) == 16, "hidl_vec must be 16B");

struct hidl_string {
    const char *mBuffer;
    uint32_t    mSize;
    bool        mOwnsBuffer;
    uint8_t     _pad[3];

    hidl_string();
    hidl_string(const char *s);
    hidl_string(const std::string &s);
    hidl_string(const hidl_string &other);
    ~hidl_string();
    hidl_string &operator=(const hidl_string &other);
    operator std::string() const;
};
static_assert(sizeof(hidl_string) == 16, "hidl_string must be 16B");

hidl_string::hidl_string() : mBuffer(""), mSize(0), mOwnsBuffer(false), _pad{0, 0, 0} {}

hidl_string::hidl_string(const char *s) : mBuffer(""), mSize(0), mOwnsBuffer(false), _pad{0, 0, 0} {
    if (s) {
        size_t len = std::strlen(s);
        char *buf = new char[len + 1];
        std::memcpy(buf, s, len + 1);
        mBuffer = buf;
        mSize = static_cast<uint32_t>(len);
        mOwnsBuffer = true;
    }
}

hidl_string::hidl_string(const std::string &s)
    : mBuffer(""), mSize(0), mOwnsBuffer(false), _pad{0, 0, 0} {
    char *buf = new char[s.size() + 1];
    std::memcpy(buf, s.data(), s.size());
    buf[s.size()] = '\0';
    mBuffer = buf;
    mSize = static_cast<uint32_t>(s.size());
    mOwnsBuffer = true;
}

hidl_string::hidl_string(const hidl_string &other)
    : mBuffer(""), mSize(0), mOwnsBuffer(false), _pad{0, 0, 0} {
    *this = other;
}

hidl_string::~hidl_string() {
    if (mOwnsBuffer && mBuffer) {
        delete[] mBuffer;
    }
    mBuffer = "";
    mSize = 0;
    mOwnsBuffer = false;
}

hidl_string &hidl_string::operator=(const hidl_string &other) {
    if (this == &other) {
        return *this;
    }
    if (mOwnsBuffer && mBuffer) {
        delete[] mBuffer;
    }
    if (other.mBuffer && other.mSize > 0) {
        char *buf = new char[other.mSize + 1];
        std::memcpy(buf, other.mBuffer, other.mSize);
        buf[other.mSize] = '\0';
        mBuffer = buf;
        mSize = other.mSize;
        mOwnsBuffer = true;
    } else {
        mBuffer = "";
        mSize = 0;
        mOwnsBuffer = false;
    }
    return *this;
}

hidl_string::operator std::string() const {
    if (!mBuffer || mSize == 0) {
        return std::string();
    }
    return std::string(mBuffer, mSize);
}

struct hidl_handle {
    const native_handle *mHandle;
    bool                 mOwnsHandle;
    uint8_t              _pad[7];

    hidl_handle();
    hidl_handle(const native_handle *handle);
    ~hidl_handle();
    hidl_handle &operator=(const native_handle *handle);
};
static_assert(sizeof(hidl_handle) == 16, "hidl_handle must be 16B");

hidl_handle::hidl_handle() : mHandle(nullptr), mOwnsHandle(false), _pad{} {}
hidl_handle::hidl_handle(const native_handle *handle)
    : mHandle(handle), mOwnsHandle(false), _pad{} {}
hidl_handle::~hidl_handle() {
    mHandle = nullptr;
    mOwnsHandle = false;
}
hidl_handle &hidl_handle::operator=(const native_handle *handle) {
    mHandle = handle;
    mOwnsHandle = false;
    return *this;
}

namespace details {

/* Exact layout verified in Mali 0x108af54..0x108afc4 & 0x108b254..0x108b28c:
 * 32B Status opaque + 1B mCheckedStatus at +0x20 -> derived int32_t mVal at +0x24! */
class return_status {
public:
    uint64_t status_words[4] = {0, 0, 0, 0}; /* +0x00..+0x1f */
    mutable bool mCheckedStatus = true;      /* +0x20 */

    return_status() = default;
    ~return_status();
    void onValueRetrieval() const;
};

return_status::~return_status() {
    mCheckedStatus = true;
}

void return_status::onValueRetrieval() const {
    mCheckedStatus = true;
}

} // namespace details

template <typename T>
struct Return : public details::return_status {
    T mVal;
    explicit Return(T v) : mVal(v) { mCheckedStatus = true; }
};

template <>
struct Return<void> : public details::return_status {
    Return() { mCheckedStatus = true; }
};
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Winvalid-offsetof"
static_assert(offsetof(Return<int32_t>, mVal) == 0x24, "Return<Error>::mVal MUST be at +0x24");
#pragma clang diagnostic pop
static_assert(sizeof(Return<void>) == 0x28, "Return<void> MUST be 0x28");

namespace graphics {
namespace common {
namespace V1_2 {
enum class PixelFormat : int32_t {
    RGBA_8888 = 1,
    RGBX_8888 = 2,
    RGB_888 = 3,
    RGB_565 = 4,
    BGRA_8888 = 5,
    RGBA_FP16 = 0x16,
    BLOB = 0x21,
    YCBCR_420_888 = 0x23,
    RGBA_1010102 = 0x2b,
    YCBCR_P010 = 0x36,
};
} // namespace V1_2
} // namespace common

namespace mapper {
namespace V4_0 {

enum class Error : int32_t {
    NONE = 0,
    BAD_BUFFER = 1,
    BAD_DESCRIPTOR = 2,
    BAD_VALUE = 3,
    NO_RESOURCES = 5,
    UNSUPPORTED = 7,
};

struct IMapper : public ::android::RefBase {
    struct MetadataType {
        hidl_string name;
        int64_t value = 0;
    };
    struct Rect {
        int32_t left = 0;
        int32_t top = 0;
        int32_t width = 0;
        int32_t height = 0;
    };
    struct BufferDescriptorInfo {
        hidl_string name;
        uint32_t width = 0;
        uint32_t height = 0;
        uint32_t layerCount = 0;
        common::V1_2::PixelFormat format = common::V1_2::PixelFormat::RGBA_8888;
        uint64_t usage = 0;
        uint64_t reservedSize = 0;
    };
    struct MetadataTypeDescription {
        MetadataType metadataType;
        hidl_string description;
        bool isGettable = true;
        bool isSettable = false;
    };

    using importBuffer_cb = std::function<void(Error, void *)>;
    using getTransportSize_cb = std::function<void(Error, uint32_t, uint32_t)>;
    using lock_cb = std::function<void(Error, void *)>;
    using unlock_cb = std::function<void(Error, const hidl_handle &)>;
    using get_cb = std::function<void(Error, const hidl_vec<uint8_t> &)>;
    using listSupportedMetadataTypes_cb =
        std::function<void(Error, const hidl_vec<MetadataTypeDescription> &)>;
    using dumpBuffer_cb = std::function<void(Error, const hidl_vec<uint8_t> &)>;
    using getReservedRegion_cb = std::function<void(Error, void *, uint64_t)>;

    static sp<IMapper> getService(const std::string &serviceName, bool getStub);

    /* Slots 0..13 (0x00..0x68): dtor (2 slots) + 12 IBase/ICInterface virtual slots */
    virtual ~IMapper();
    virtual void _ibase_02() {}
    virtual void _ibase_03() {}
    virtual void _ibase_04() {}
    virtual void _ibase_05() {}
    virtual void _ibase_06() {}
    virtual void _ibase_07() {}
    virtual void _ibase_08() {}
    virtual void _ibase_09() {}
    virtual void _ibase_10() {}
    virtual void _ibase_11() {}
    virtual void _ibase_12() {}
    virtual void _ibase_13() {}

    /* Verified IMapper 4.0 vtable slots +0x70..+0xe8 (indices 14..29) */
    virtual Return<void> importBuffer(const hidl_handle &rawHandle, importBuffer_cb _hidl_cb) = 0;             /* +0x70 */
    virtual Return<Error> freeBuffer(void *buffer) = 0;                                                         /* +0x78 */
    virtual Return<Error> validateBufferSize(void *buffer, const BufferDescriptorInfo &desc, uint32_t stride) = 0; /* +0x80 */
    virtual Return<void> getTransportSize(void *buffer, getTransportSize_cb _hidl_cb) = 0;                      /* +0x88 */
    virtual Return<void> lock(void *buffer, uint64_t cpuUsage, const Rect &region,
                              const hidl_handle &acquireFence, lock_cb _hidl_cb) = 0;                         /* +0x90 */
    virtual Return<void> unlock(void *buffer, unlock_cb _hidl_cb) = 0;                                          /* +0x98 */
    virtual Return<Error> flushLockedBuffer(void *buffer) = 0;                                                  /* +0xa0 */
    virtual Return<Error> rereadLockedBuffer(void *buffer) = 0;                                                 /* +0xa8 */
    virtual Return<Error> isSupported(const BufferDescriptorInfo &desc) = 0;                                    /* +0xb0 */
    virtual Return<void> get(void *buffer, const MetadataType &metadataType, get_cb _hidl_cb) = 0;              /* +0xb8 */
    virtual Return<Error> set(void *buffer, const MetadataType &metadataType, const hidl_vec<uint8_t> &metadata) = 0; /* +0xc0 */
    virtual Return<Error> getFromBufferDescriptorInfo(const BufferDescriptorInfo &desc, const MetadataType &mt, void *out) = 0; /* +0xc8 */
    virtual Return<void> listSupportedMetadataTypes(listSupportedMetadataTypes_cb _hidl_cb) = 0;                /* +0xd0 */
    virtual Return<void> dumpBuffer(void *buffer, dumpBuffer_cb _hidl_cb) = 0;                                  /* +0xd8 */
    virtual Return<void> dumpBuffers(dumpBuffer_cb _hidl_cb) = 0;                                               /* +0xe0 */
    virtual Return<void> getReservedRegion(void *buffer, getReservedRegion_cb _hidl_cb) = 0;                    /* +0xe8 */
};

static inline void put_u32(std::vector<uint8_t> &v, uint32_t val) {
    const uint8_t *p = reinterpret_cast<const uint8_t *>(&val);
    v.insert(v.end(), p, p + 4);
}
static inline void put_u64(std::vector<uint8_t> &v, uint64_t val) {
    const uint8_t *p = reinterpret_cast<const uint8_t *>(&val);
    v.insert(v.end(), p, p + 8);
}
static inline void put_str(std::vector<uint8_t> &v, const char *s) {
    size_t len = s ? std::strlen(s) : 0U;
    put_u64(v, static_cast<uint64_t>(len));
    if (len > 0U) {
        const uint8_t *p = reinterpret_cast<const uint8_t *>(s);
        v.insert(v.end(), p, p + len);
    }
}
static inline void put_ext_type(std::vector<uint8_t> &v, const char *name, int64_t val) {
    put_str(v, name);
    put_u64(v, static_cast<uint64_t>(val));
}
static inline void put_plane_comp(std::vector<uint8_t> &v, int64_t ctype, int64_t off_bits, int64_t sz_bits) {
    put_ext_type(v, "android.hardware.graphics.common.PlaneLayoutComponentType", ctype);
    put_u64(v, static_cast<uint64_t>(off_bits));
    put_u64(v, static_cast<uint64_t>(sz_bits));
}

static void afbc_plane_alloc_dims_shim(uint64_t w, uint64_t h, uint64_t mod,
                                       uint64_t &out_w, uint64_t &out_h) {
    if (mod == 0ULL) {
        out_w = w;
        out_h = h;
        return;
    }
    const uint64_t sb = mod & 0xFULL;
    const bool tiled = ((mod & 0x100ULL) != 0ULL);
    const uint64_t ax = (sb == 2ULL) ? (tiled ? 256ULL : 32ULL) : (tiled ? 128ULL : 16ULL);
    const uint64_t ay = (sb == 2ULL) ? (tiled ? 64ULL : 8ULL) : (tiled ? 128ULL : 16ULL);
    out_w = ((w + ax - 1ULL) / ax) * ax;
    out_h = ((h + ay - 1ULL) / ay) * ay;
}

static void append_gralloc4_planes(std::vector<uint8_t> &bytes, const dijun_shim_buffer_meta_t &m) {
    const uint32_t fmt = m.ohos_format;
    const uint64_t w = m.width;
    const uint64_t h = m.height;
    uint64_t plane_w = w;
    uint64_t plane_h = h;
    afbc_plane_alloc_dims_shim(w, h, m.drm_modifier, plane_w, plane_h);
    const uint64_t cw = (w + 1ULL) / 2ULL;
    const uint64_t ch = (h + 1ULL) / 2ULL;

    /* DPU D1+ AFBC YUV (NV12 / P010) single-plane merged layout contract */
    if (m.drm_modifier != 0ULL && (fmt == 24U || fmt == 35U)) {
        const int64_t cbits = (fmt == 35U) ? 10LL : 8LL;
        put_u64(bytes, 1ULL);
        put_u64(bytes, 3ULL);
        put_plane_comp(bytes, 1LL, 0, cbits);
        put_plane_comp(bytes, 2LL, cbits, cbits);
        put_plane_comp(bytes, 4LL, cbits * 2, cbits);
        put_u64(bytes, m.plane_offsets[0]);
        put_u64(bytes, 0ULL);
        put_u64(bytes, m.plane_strides[0]);
        put_u64(bytes, plane_w);
        put_u64(bytes, plane_h);
        put_u64(bytes, m.plane_sizes[0]);
        put_u64(bytes, 1ULL);
        put_u64(bytes, 1ULL);
        return;
    }

    if (fmt == 24U || fmt == 25U) {
        const bool nv21 = (fmt == 25U);
        put_u64(bytes, 2ULL);
        put_u64(bytes, 1ULL);
        put_plane_comp(bytes, 1LL, 0, 8);
        put_u64(bytes, m.plane_offsets[0]);
        put_u64(bytes, 8ULL);
        put_u64(bytes, m.plane_strides[0]);
        put_u64(bytes, w);
        put_u64(bytes, h);
        put_u64(bytes, m.plane_sizes[0]);
        put_u64(bytes, 1ULL);
        put_u64(bytes, 1ULL);

        put_u64(bytes, 2ULL);
        put_plane_comp(bytes, 2LL, nv21 ? 8 : 0, 8);
        put_plane_comp(bytes, 4LL, nv21 ? 0 : 8, 8);
        put_u64(bytes, m.plane_offsets[1]);
        put_u64(bytes, 16ULL);
        put_u64(bytes, m.plane_strides[1]);
        put_u64(bytes, cw);
        put_u64(bytes, ch);
        put_u64(bytes, m.plane_sizes[1]);
        put_u64(bytes, 2ULL);
        put_u64(bytes, 2ULL);
        return;
    }
    if (fmt == 35U || fmt == 36U) {
        const bool crcb = (fmt == 36U);
        put_u64(bytes, 2ULL);
        put_u64(bytes, 1ULL);
        put_plane_comp(bytes, 1LL, 6, 10);
        put_u64(bytes, m.plane_offsets[0]);
        put_u64(bytes, 16ULL);
        put_u64(bytes, m.plane_strides[0]);
        put_u64(bytes, w);
        put_u64(bytes, h);
        put_u64(bytes, m.plane_sizes[0]);
        put_u64(bytes, 1ULL);
        put_u64(bytes, 1ULL);

        put_u64(bytes, 2ULL);
        put_plane_comp(bytes, 2LL, crcb ? 22 : 6, 10);
        put_plane_comp(bytes, 4LL, crcb ? 6 : 22, 10);
        put_u64(bytes, m.plane_offsets[1]);
        put_u64(bytes, 32ULL);
        put_u64(bytes, m.plane_strides[1]);
        put_u64(bytes, cw);
        put_u64(bytes, ch);
        put_u64(bytes, m.plane_sizes[1]);
        put_u64(bytes, 2ULL);
        put_u64(bytes, 2ULL);
        return;
    }
    if (fmt == 28U || fmt == 29U) {
        const bool yv12 = (fmt == 29U);
        put_u64(bytes, 3ULL);
        put_u64(bytes, 1ULL);
        put_plane_comp(bytes, 1LL, 0, 8);
        put_u64(bytes, m.plane_offsets[0]);
        put_u64(bytes, 8ULL);
        put_u64(bytes, m.plane_strides[0]);
        put_u64(bytes, w);
        put_u64(bytes, h);
        put_u64(bytes, m.plane_sizes[0]);
        put_u64(bytes, 1ULL);
        put_u64(bytes, 1ULL);
        for (uint32_t i = 1U; i <= 2U; ++i) {
            int64_t ct = (i == 1U) ? (yv12 ? 4LL : 2LL) : (yv12 ? 2LL : 4LL);
            put_u64(bytes, 1ULL);
            put_plane_comp(bytes, ct, 0, 8);
            put_u64(bytes, m.plane_offsets[i]);
            put_u64(bytes, 8ULL);
            put_u64(bytes, m.plane_strides[i]);
            put_u64(bytes, cw);
            put_u64(bytes, ch);
            put_u64(bytes, m.plane_sizes[i]);
            put_u64(bytes, 2ULL);
            put_u64(bytes, 2ULL);
        }
        return;
    }
    put_u64(bytes, 1ULL);
    if (fmt == 3U || fmt == 14U) {
        put_u64(bytes, 3ULL);
        put_plane_comp(bytes, 1024LL, 11, 5);
        put_plane_comp(bytes, 2048LL, 5, 6);
        put_plane_comp(bytes, 4096LL, 0, 5);
        put_u64(bytes, m.plane_offsets[0]);
        put_u64(bytes, (m.drm_modifier != 0ULL) ? 0ULL : 16ULL);
    } else if (fmt == 34U) {
        put_u64(bytes, 4ULL);
        put_plane_comp(bytes, 1024LL, 0, 10);
        put_plane_comp(bytes, 2048LL, 10, 10);
        put_plane_comp(bytes, 4096LL, 20, 10);
        put_plane_comp(bytes, 1073741824LL, 30, 2);
        put_u64(bytes, m.plane_offsets[0]);
        put_u64(bytes, (m.drm_modifier != 0ULL) ? 0ULL : 32ULL);
    } else if (fmt == 39U) {
        put_u64(bytes, 4ULL);
        put_plane_comp(bytes, 1024LL, 0, 16);
        put_plane_comp(bytes, 2048LL, 16, 16);
        put_plane_comp(bytes, 4096LL, 32, 16);
        put_plane_comp(bytes, 1073741824LL, 48, 16);
        put_u64(bytes, m.plane_offsets[0]);
        put_u64(bytes, (m.drm_modifier != 0ULL) ? 0ULL : 64ULL);
    } else if (fmt == 38U) {
        put_u64(bytes, 0ULL);
        put_u64(bytes, 0ULL);
        put_u64(bytes, 8ULL);
    } else {
        const bool is_bgra = (fmt == 20U || fmt == 19U);
        const bool has_a = (fmt != 11U && fmt != 19U);
        put_u64(bytes, has_a ? 4ULL : 3ULL);
        put_plane_comp(bytes, 1024LL, is_bgra ? 16 : 0, 8);
        put_plane_comp(bytes, 2048LL, 8, 8);
        put_plane_comp(bytes, 4096LL, is_bgra ? 0 : 16, 8);
        if (has_a) {
            put_plane_comp(bytes, 1073741824LL, 24, 8);
        }
        put_u64(bytes, m.plane_offsets[0]);
        put_u64(bytes, (m.drm_modifier != 0ULL) ? 0ULL : 32ULL);
    }
    put_u64(bytes, m.plane_strides[0]);
    put_u64(bytes, plane_w);
    put_u64(bytes, plane_h);
    put_u64(bytes, m.plane_sizes[0]);
    put_u64(bytes, 1ULL);
    put_u64(bytes, 1ULL);
}

class DijunHidlMapper final : public IMapper {
public:
    Return<void> importBuffer(const hidl_handle &rawHandle, importBuffer_cb _hidl_cb) override {
        void *imp = nullptr;
        Error err = Error::NO_RESOURCES;
        if (g_cbs_bound.load(std::memory_order_acquire) && g_host_cbs.import_native_handle && rawHandle.mHandle) {
            if (g_host_cbs.import_native_handle(rawHandle.mHandle, &imp) == 0 && imp) {
                err = Error::NONE;
            }
        }
        if (_hidl_cb) _hidl_cb(err, imp);
        return Return<void>();
    }

    Return<Error> freeBuffer(void *buffer) override {
        if (!buffer) return Return<Error>(Error::BAD_BUFFER);
        if (g_cbs_bound.load(std::memory_order_acquire) && g_host_cbs.free_native_handle) {
            if (g_host_cbs.free_native_handle(buffer) == 0) {
                return Return<Error>(Error::NONE);
            }
        }
        return Return<Error>(Error::BAD_BUFFER);
    }

    Return<Error> validateBufferSize(void *buffer, const BufferDescriptorInfo &desc, uint32_t stride) override {
        (void)buffer; (void)desc; (void)stride;
        return Return<Error>(Error::NONE);
    }

    Return<void> getTransportSize(void *buffer, getTransportSize_cb _hidl_cb) override {
        const native_handle *nh = reinterpret_cast<const native_handle *>(buffer);
        uint32_t nfds = (nh && nh->numFds >= 0) ? static_cast<uint32_t>(nh->numFds) : 0;
        uint32_t nints = (nh && nh->numInts >= 0) ? static_cast<uint32_t>(nh->numInts) : 0;
        if (_hidl_cb) _hidl_cb(nh ? Error::NONE : Error::BAD_BUFFER, nfds, nints);
        return Return<void>();
    }

    Return<void> lock(void *buffer, uint64_t cpuUsage, const Rect &region,
                      const hidl_handle &acquireFence, lock_cb _hidl_cb) override {
        void *vaddr = nullptr;
        Error err = Error::BAD_VALUE;
        int afd = -1;
        if (acquireFence.mHandle && acquireFence.mHandle->numFds > 0) {
            afd = acquireFence.mHandle->data[0];
        }
        if (g_cbs_bound.load(std::memory_order_acquire) && g_host_cbs.lock_native_handle && buffer) {
            if (g_host_cbs.lock_native_handle(buffer, cpuUsage, region.left, region.top,
                                              region.left + region.width,
                                              region.top + region.height, afd, &vaddr) == 0) {
                err = Error::NONE;
            }
        }
        if (_hidl_cb) _hidl_cb(err, vaddr);
        return Return<void>();
    }

    Return<void> unlock(void *buffer, unlock_cb _hidl_cb) override {
        int32_t rfd = -1;
        Error err = Error::BAD_BUFFER;
        if (g_cbs_bound.load(std::memory_order_acquire) && g_host_cbs.unlock_native_handle && buffer) {
            if (g_host_cbs.unlock_native_handle(buffer, &rfd) == 0) {
                err = Error::NONE;
            }
        }
        (void)rfd;
        hidl_handle hh(nullptr);
        if (_hidl_cb) _hidl_cb(err, hh);
        return Return<void>();
    }

    Return<Error> flushLockedBuffer(void *buffer) override {
        (void)buffer;
        return Return<Error>(Error::NONE);
    }

    Return<Error> rereadLockedBuffer(void *buffer) override {
        (void)buffer;
        return Return<Error>(Error::NONE);
    }

    Return<Error> isSupported(const BufferDescriptorInfo &desc) override {
        (void)desc;
        return Return<Error>(Error::NONE);
    }

    Return<void> get(void *buffer, const MetadataType &metadataType, get_cb _hidl_cb) override {
        static constexpr const char *kArmMetaDesc = "arm.graphics.ArmMetadataType";
        static constexpr const char *kXringMetaDesc = "xring.graphics.XringMetadataType";
        hidl_vec<uint8_t> vec;
        const char *mname = metadataType.name.mBuffer;
        if (!mname) {
            if (_hidl_cb) _hidl_cb(Error::UNSUPPORTED, vec);
            return Return<void>();
        }
        const bool is_plane_fds =
            ((std::strcmp(mname, kArmMetaDesc) == 0 ||
              std::strcmp(mname, kXringMetaDesc) == 0) &&
             metadataType.value == 1);
        const bool is_arm_datatype =
            (std::strcmp(mname, kArmMetaDesc) == 0 && metadataType.value == 2);
        const bool is_std_meta =
            (!is_plane_fds && !is_arm_datatype &&
             std::strstr(mname, "StandardMetadataType") != nullptr);
        if (!is_plane_fds && !is_arm_datatype && !is_std_meta) {
            if (_hidl_cb) _hidl_cb(Error::UNSUPPORTED, vec);
            return Return<void>();
        }
        dijun_shim_buffer_meta_t m = {};
        if (!buffer || !g_cbs_bound.load(std::memory_order_acquire) || !g_host_cbs.query_buffer_meta ||
            g_host_cbs.query_buffer_meta(buffer, &m) != 0) {
            if (_hidl_cb) _hidl_cb(Error::BAD_BUFFER, vec);
            return Return<void>();
        }
        std::vector<uint8_t> bytes;
        if (is_plane_fds) {
            if (m.dmabuf_fd < 0) {
                if (_hidl_cb) _hidl_cb(Error::BAD_BUFFER, vec);
                return Return<void>();
            }
            uint32_t cnt = (m.plane_count >= 1U && m.plane_count <= 3U) ? m.plane_count : 1U;
            put_u64(bytes, static_cast<uint64_t>(cnt));
            for (uint32_t i = 0; i < cnt; ++i) {
                put_u64(bytes, static_cast<uint64_t>(static_cast<int64_t>(m.dmabuf_fd)));
            }
            vec.setTo(bytes.data(), bytes.size());
            if (_hidl_cb) _hidl_cb(Error::NONE, vec);
            return Return<void>();
        }
        if (is_arm_datatype) {
            put_u64(bytes, 0ULL);
            vec.setTo(bytes.data(), bytes.size());
            if (_hidl_cb) _hidl_cb(Error::NONE, vec);
            return Return<void>();
        }
        put_str(bytes, "android.hardware.graphics.common.StandardMetadataType");
        put_u64(bytes, static_cast<uint64_t>(metadataType.value));
        Error err = Error::NONE;
        switch (metadataType.value) {
        case 1: put_u64(bytes, m.buffer_id); break;
        case 2: put_str(bytes, "dijun-ohos"); break;
        case 3: put_u64(bytes, m.width); break;
        case 4: put_u64(bytes, m.height); break;
        case 5: put_u64(bytes, m.layer_count); break;
        case 6: put_u32(bytes, m.android_format); break;
        case 7: put_u32(bytes, m.drm_fourcc); break;
        case 8: put_u64(bytes, m.drm_modifier); break;
        case 9: put_u64(bytes, m.usage); break;
        case 10: put_u64(bytes, m.allocation_size); break;
        case 11: put_u64(bytes, (m.usage & (1ULL << 14)) ? 1ULL : 0ULL); break;
        case 12:
            if (m.drm_modifier != 0ULL) {
                /* OS4 mapper.xring.so arm.graphics.Compression: 0 = AFBC, 1 = AFRC */
                put_ext_type(bytes, "arm.graphics.Compression",
                             ((m.drm_modifier >> 52) == 0x082ULL) ? 1LL : static_cast<int64_t>(m.compression_value));
            } else {
                /* android.hardware.graphics.common.Compression: 0 = NONE */
                put_ext_type(bytes, "android.hardware.graphics.common.Compression", 0LL);
            }
            break;
        case 13: put_ext_type(bytes, "android.hardware.graphics.common.Interlaced", static_cast<int64_t>(m.interlaced_value)); break;
        case 14: put_ext_type(bytes, "android.hardware.graphics.common.ChromaSiting", static_cast<int64_t>(m.chroma_h_siting)); break;
        case 15: append_gralloc4_planes(bytes, m); break;
        case 16:
            put_u64(bytes, 1ULL);
            put_u32(bytes, static_cast<uint32_t>(m.crop_left));
            put_u32(bytes, static_cast<uint32_t>(m.crop_top));
            put_u32(bytes, static_cast<uint32_t>(m.crop_right));
            put_u32(bytes, static_cast<uint32_t>(m.crop_bottom));
            break;
        case 17:
            put_u32(bytes, m.dataspace);
            break;
        case 18:
            put_u32(bytes, 1U);
            break;
        case 23:
        case 24:
            put_u32(bytes, m.stride_px ? m.stride_px : static_cast<uint32_t>(m.width));
            break;
        default:
            err = Error::UNSUPPORTED;
            break;
        }
        if (err == Error::NONE && !bytes.empty()) {
            vec.setTo(bytes.data(), bytes.size());
        }
        if (_hidl_cb) _hidl_cb(err, vec);
        return Return<void>();
    }

    Return<Error> set(void *buffer, const MetadataType &metadataType, const hidl_vec<uint8_t> &metadata) override {
        (void)buffer; (void)metadataType; (void)metadata;
        return Return<Error>(Error::NONE);
    }

    Return<Error> getFromBufferDescriptorInfo(const BufferDescriptorInfo &desc, const MetadataType &mt, void *out) override {
        (void)desc; (void)mt; (void)out;
        return Return<Error>(Error::UNSUPPORTED);
    }

    Return<void> listSupportedMetadataTypes(listSupportedMetadataTypes_cb _hidl_cb) override {
        hidl_vec<MetadataTypeDescription> list;
        if (_hidl_cb) _hidl_cb(Error::NONE, list);
        return Return<void>();
    }

    Return<void> dumpBuffer(void *buffer, dumpBuffer_cb _hidl_cb) override {
        (void)buffer;
        hidl_vec<uint8_t> vec;
        if (_hidl_cb) _hidl_cb(Error::NONE, vec);
        return Return<void>();
    }

    Return<void> dumpBuffers(dumpBuffer_cb _hidl_cb) override {
        hidl_vec<uint8_t> vec;
        if (_hidl_cb) _hidl_cb(Error::NONE, vec);
        return Return<void>();
    }

    Return<void> getReservedRegion(void *buffer, getReservedRegion_cb _hidl_cb) override {
        (void)buffer;
        if (_hidl_cb) _hidl_cb(Error::UNSUPPORTED, nullptr, 0);
        return Return<void>();
    }
};

IMapper::~IMapper() = default;

sp<IMapper> IMapper::getService(const std::string &serviceName, bool getStub) {
    (void)serviceName; (void)getStub;
    static DijunHidlMapper mapper_singleton;
    return sp<IMapper>(&mapper_singleton);
}

} // namespace V4_0
} // namespace mapper
} // namespace graphics
} // namespace hardware

namespace gralloc4 {

static inline bool read_u32(const hardware::hidl_vec<uint8_t> &vec, size_t off, uint32_t *out) {
    if (!vec.mBuffer || off + 4 > vec.mSize) return false;
    std::memcpy(out, vec.mBuffer + off, 4);
    return true;
}

static inline bool read_u64(const hardware::hidl_vec<uint8_t> &vec, size_t off, uint64_t *out) {
    if (!vec.mBuffer || off + 8 > vec.mSize) return false;
    std::memcpy(out, vec.mBuffer + off, 8);
    return true;
}

/* Transparently skips the 69-byte AOSP StandardMetadataType header if present */
static inline size_t payload_offset(const hardware::hidl_vec<uint8_t> &vec) {
    static const char kStdHdr[] = "android.hardware.graphics.common.StandardMetadataType";
    constexpr size_t kStdLen = sizeof(kStdHdr) - 1U;
    uint64_t len = 0;
    if (vec.mBuffer && vec.mSize >= 8U + kStdLen + 8U && read_u64(vec, 0, &len) && len == kStdLen) {
        if (std::memcmp(vec.mBuffer + 8U, kStdHdr, kStdLen) == 0) {
            return 8U + kStdLen + 8U;
        }
    }
    return 0U;
}

static inline bool read_str(const hardware::hidl_vec<uint8_t> &vec, size_t *io_off, std::string *out) {
    uint64_t len = 0;
    if (!read_u64(vec, *io_off, &len)) return false;
    *io_off += 8U;
    if (len > vec.mSize || *io_off + static_cast<size_t>(len) > vec.mSize) return false;
    if (out) {
        out->assign(reinterpret_cast<const char *>(vec.mBuffer + *io_off), static_cast<size_t>(len));
    }
    *io_off += static_cast<size_t>(len);
    return true;
}

using aidl::android::hardware::graphics::common::Dataspace;
using aidl::android::hardware::graphics::common::ExtendableType;
using aidl::android::hardware::graphics::common::PlaneLayout;
using aidl::android::hardware::graphics::common::PlaneLayoutComponent;
using aidl::android::hardware::graphics::common::Rect;
using hardware::graphics::common::V1_2::PixelFormat;
using hardware::graphics::mapper::V4_0::IMapper;

int decodeWidth(const hardware::hidl_vec<uint8_t> &input, uint64_t *outWidth) {
    return (outWidth && read_u64(input, payload_offset(input), outWidth)) ? 0 : -22;
}

int decodeHeight(const hardware::hidl_vec<uint8_t> &input, uint64_t *outHeight) {
    return (outHeight && read_u64(input, payload_offset(input), outHeight)) ? 0 : -22;
}

int decodeLayerCount(const hardware::hidl_vec<uint8_t> &input, uint64_t *outLayerCount) {
    return (outLayerCount && read_u64(input, payload_offset(input), outLayerCount)) ? 0 : -22;
}

int decodeUsage(const hardware::hidl_vec<uint8_t> &input, uint64_t *outUsage) {
    return (outUsage && read_u64(input, payload_offset(input), outUsage)) ? 0 : -22;
}

int decodeAllocationSize(const hardware::hidl_vec<uint8_t> &input, uint64_t *outSize) {
    return (outSize && read_u64(input, payload_offset(input), outSize)) ? 0 : -22;
}

int decodePixelFormatRequested(const hardware::hidl_vec<uint8_t> &input, PixelFormat *outFmt) {
    uint32_t raw = 0;
    if (!outFmt || !read_u32(input, payload_offset(input), &raw)) return -22;
    *outFmt = static_cast<PixelFormat>(static_cast<int32_t>(raw));
    return 0;
}

int decodePixelFormatFourCC(const hardware::hidl_vec<uint8_t> &input, uint32_t *outFourCC) {
    return (outFourCC && read_u32(input, payload_offset(input), outFourCC)) ? 0 : -22;
}

int decodePixelFormatModifier(const hardware::hidl_vec<uint8_t> &input, uint64_t *outModifier) {
    return (outModifier && read_u64(input, payload_offset(input), outModifier)) ? 0 : -22;
}

int decodeUint32(const IMapper::MetadataType &metadataType,
                 const hardware::hidl_vec<uint8_t> &input,
                 uint32_t *outValue) {
    (void)metadataType;
    return (outValue && read_u32(input, payload_offset(input), outValue)) ? 0 : -22;
}

int decodeDataspace(const hardware::hidl_vec<uint8_t> &input, Dataspace *outDataspace) {
    uint32_t raw = 0;
    if (!outDataspace || !read_u32(input, payload_offset(input), &raw)) return -22;
    *outDataspace = static_cast<Dataspace>(static_cast<int32_t>(raw));
    return 0;
}

int encodeDataspace(const Dataspace &dataspace, hardware::hidl_vec<uint8_t> *out) {
    if (!out) return -22;
    std::vector<uint8_t> bytes;
    hardware::graphics::mapper::V4_0::put_str(bytes, "android.hardware.graphics.common.StandardMetadataType");
    hardware::graphics::mapper::V4_0::put_u64(bytes, 17ULL);
    hardware::graphics::mapper::V4_0::put_u32(bytes, static_cast<uint32_t>(static_cast<int32_t>(dataspace)));
    out->setTo(bytes.data(), bytes.size());
    return 0;
}

int decodeCompression(const hardware::hidl_vec<uint8_t> &input, ExtendableType *outComp) {
    if (!outComp) return -22;
    size_t off = payload_offset(input);
    if (off < input.mSize) {
        std::string nm;
        uint64_t val = 0;
        if (read_str(input, &off, &nm) && read_u64(input, off, &val)) {
            outComp->name = nm;
            outComp->value = static_cast<int64_t>(val);
            return 0;
        }
    }
    outComp->name = "android.hardware.graphics.common.Compression";
    outComp->value = 0;
    return 0;
}

int encodeCompression(const ExtendableType &comp, hardware::hidl_vec<uint8_t> *out) {
    if (!out) return -22;
    std::vector<uint8_t> bytes;
    hardware::graphics::mapper::V4_0::put_str(bytes, "android.hardware.graphics.common.StandardMetadataType");
    hardware::graphics::mapper::V4_0::put_u64(bytes, 12ULL);
    hardware::graphics::mapper::V4_0::put_ext_type(bytes, comp.name.c_str(), comp.value);
    out->setTo(bytes.data(), bytes.size());
    return 0;
}

int decodeChromaSiting(const hardware::hidl_vec<uint8_t> &input, ExtendableType *outSiting) {
    if (!outSiting) return -22;
    size_t off = payload_offset(input);
    if (off < input.mSize) {
        std::string nm;
        uint64_t val = 0;
        if (read_str(input, &off, &nm) && read_u64(input, off, &val)) {
            outSiting->name = nm;
            outSiting->value = static_cast<int64_t>(val);
            return 0;
        }
    }
    outSiting->name = "android.hardware.graphics.common.ChromaSiting";
    outSiting->value = 0;
    return 0;
}

int encodeChromaSiting(const ExtendableType &siting, hardware::hidl_vec<uint8_t> *out) {
    if (!out) return -22;
    std::vector<uint8_t> bytes;
    hardware::graphics::mapper::V4_0::put_str(bytes, "android.hardware.graphics.common.StandardMetadataType");
    hardware::graphics::mapper::V4_0::put_u64(bytes, 14ULL);
    hardware::graphics::mapper::V4_0::put_ext_type(bytes, siting.name.c_str(), siting.value);
    out->setTo(bytes.data(), bytes.size());
    return 0;
}

int decodeCrop(const hardware::hidl_vec<uint8_t> &input,
               std::vector<Rect> *outCrop) {
    if (!outCrop) return -22;
    size_t off = payload_offset(input);
    uint64_t count = 0;
    if (!read_u64(input, off, &count) || count > 16ULL) return -22;
    off += 8U;
    outCrop->clear();
    for (uint64_t i = 0; i < count; ++i) {
        uint32_t l = 0, t = 0, r = 0, b = 0;
        if (!read_u32(input, off, &l) || !read_u32(input, off + 4, &t) ||
            !read_u32(input, off + 8, &r) || !read_u32(input, off + 12, &b)) {
            return -22;
        }
        Rect rc;
        rc.left = static_cast<int32_t>(l);
        rc.top = static_cast<int32_t>(t);
        rc.right = static_cast<int32_t>(r);
        rc.bottom = static_cast<int32_t>(b);
        outCrop->push_back(rc);
        off += 16;
    }
    return 0;
}

int encodeCrop(const std::vector<Rect> &crop, hardware::hidl_vec<uint8_t> *out) {
    if (!out) return -22;
    std::vector<uint8_t> buf;
    hardware::graphics::mapper::V4_0::put_str(buf, "android.hardware.graphics.common.StandardMetadataType");
    hardware::graphics::mapper::V4_0::put_u64(buf, 16ULL);
    hardware::graphics::mapper::V4_0::put_u64(buf, static_cast<uint64_t>(crop.size()));
    for (const auto &r : crop) {
        const uint8_t *rp = reinterpret_cast<const uint8_t *>(&r);
        buf.insert(buf.end(), rp, rp + sizeof(Rect));
    }
    out->setTo(buf.data(), buf.size());
    return 0;
}

int decodePlaneLayouts(const hardware::hidl_vec<uint8_t> &input,
                       std::vector<PlaneLayout> *outLayouts) {
    if (!outLayouts) return -22;
    size_t off = payload_offset(input);
    uint64_t count = 0;
    if (!read_u64(input, off, &count) || count > 4ULL) return -22;
    off += 8U;
    outLayouts->clear();
    for (uint64_t i = 0; i < count; ++i) {
        uint64_t ncomp = 0;
        if (!read_u64(input, off, &ncomp) || ncomp > 8ULL) return -22;
        off += 8U;
        PlaneLayout pl;
        for (uint64_t c = 0; c < ncomp; ++c) {
            PlaneLayoutComponent pc;
            uint64_t cval = 0, coff = 0, csz = 0;
            if (!read_str(input, &off, &pc.type.name) ||
                !read_u64(input, off, &cval) ||
                !read_u64(input, off + 8U, &coff) ||
                !read_u64(input, off + 16U, &csz)) {
                return -22;
            }
            off += 24U;
            pc.type.value = static_cast<int64_t>(cval);
            pc.offsetInBits = static_cast<int64_t>(coff);
            pc.sizeInBits = static_cast<int64_t>(csz);
            pl.components.push_back(std::move(pc));
        }
        uint64_t poff = 0, sinc = 0, pstride = 0, pw = 0, ph = 0, psz = 0, hsub = 0, vsub = 0;
        if (!read_u64(input, off, &poff) ||
            !read_u64(input, off + 8U, &sinc) ||
            !read_u64(input, off + 16U, &pstride) ||
            !read_u64(input, off + 24U, &pw) ||
            !read_u64(input, off + 32U, &ph) ||
            !read_u64(input, off + 40U, &psz) ||
            !read_u64(input, off + 48U, &hsub) ||
            !read_u64(input, off + 56U, &vsub)) {
            return -22;
        }
        off += 64U;
        pl.offsetInBytes = static_cast<int64_t>(poff);
        pl.sampleIncrementInBits = static_cast<int64_t>(sinc);
        pl.strideInBytes = static_cast<int64_t>(pstride);
        pl.widthInSamples = static_cast<int64_t>(pw);
        pl.heightInSamples = static_cast<int64_t>(ph);
        pl.totalSizeInBytes = static_cast<int64_t>(psz);
        pl.horizontalSubsampling = static_cast<int64_t>(hsub);
        pl.verticalSubsampling = static_cast<int64_t>(vsub);
        outLayouts->push_back(std::move(pl));
    }
    return 0;
}

int decodeSmpte2094_40(const hardware::hidl_vec<uint8_t> &input,
                       std::optional<std::vector<uint8_t>> *outMeta) {
    (void)input;
    if (!outMeta) return -22;
    outMeta->reset();
    return 0;
}

int encodeSmpte2094_40(const std::optional<std::vector<uint8_t>> &meta,
                       hardware::hidl_vec<uint8_t> *out) {
    (void)meta;
    if (!out) return -22;
    out->setTo(nullptr, 0);
    return 0;
}

} // namespace gralloc4
} // namespace android

#ifdef __aarch64__
/* Expose the 8 NDK _Unwind_* entrypoints with default visibility forwarding to
 * renamed __dijun_raw_Unwind_* symbols from NDK r30 libunwind.a. */
__asm__(
    ".text\n"
    ".macro DIJUN_UNW_EXPORT name\n"
    "    .global \\name\n"
    "    .type \\name, %function\n"
    "\\name:\n"
    "    bti c\n"
    "    b __dijun_raw\\name\n"
    ".endm\n"
    "DIJUN_UNW_EXPORT _Unwind_DeleteException\n"
    "DIJUN_UNW_EXPORT _Unwind_GetIP\n"
    "DIJUN_UNW_EXPORT _Unwind_GetLanguageSpecificData\n"
    "DIJUN_UNW_EXPORT _Unwind_GetRegionStart\n"
    "DIJUN_UNW_EXPORT _Unwind_RaiseException\n"
    "DIJUN_UNW_EXPORT _Unwind_Resume\n"
    "DIJUN_UNW_EXPORT _Unwind_SetGR\n"
    "DIJUN_UNW_EXPORT _Unwind_SetIP\n"
);
#endif

#ifndef __ANDROID__
#include <cstdlib>
#include <unistd.h>

extern "C" int dijun_test_bionic_shim_p2c_hotfix(void) {
    if (std::is_trivially_destructible<ndk::ScopedAStatus>::value) {
        return -1;
    }
    int dummy_binder = 0x1234;
    auto alloc = aidl::android::hardware::graphics::allocator::IAllocator::fromBinder(
        ndk::SpAIBinder(&dummy_binder));
    if (!alloc) return -2;

    int32_t ver = 0;
    ndk::ScopedAStatus st_ver = alloc->getInterfaceVersion(&ver);
    if (st_ver.mStatus == nullptr || ver != 2) return -3;

    std::string suffix;
    ndk::ScopedAStatus st_suf = alloc->getIMapperLibrarySuffix(&suffix);
    if (st_suf.mStatus == nullptr || suffix != "dijun") return -4;

    const dijun_host_shim_callbacks_t *cbs = dijun_host_get_shim_callbacks();
    if (!cbs || dijun_bionic_shim_bind_callbacks(cbs) != 0) return -5;

    void *raw_nh = nullptr;
    uint32_t stride_px = 0;
    if (cbs->alloc_native_handle(64, 64, 1U, 0x300ULL, 1U, &raw_nh, &stride_px) != 0 || !raw_nh) {
        return -6;
    }

    using ::android::hardware::graphics::mapper::V4_0::Error;
    using ::android::hardware::graphics::mapper::V4_0::IMapper;
    using ::android::hardware::hidl_handle;
    using ::android::hardware::hidl_string;
    using ::android::hardware::hidl_vec;

    auto mapper = IMapper::getService("default", true);
    if (!mapper.get()) return -7;

    void *imp = nullptr;
    Error imp_err = Error::BAD_BUFFER;
    mapper.get()->importBuffer(hidl_handle(reinterpret_cast<const native_handle *>(raw_nh)),
                               [&](Error e, void *b) { imp_err = e; imp = b; });
    if (imp_err != Error::NONE || !imp) return -8;

    dijun_shim_buffer_meta_t imp_meta = {};
    if (cbs->query_buffer_meta(imp, &imp_meta) != 0 || imp_meta.dmabuf_fd < 0 || imp_meta.plane_count != 1U) {
        return -16;
    }

    /* Bug #4 regression check: arm.graphics.ArmMetadataType::PLANE_FDS (value=1) -> Error::NONE + raw 16B */
    Error arm_err = Error::UNSUPPORTED;
    uint32_t arm_sz = 0U;
    int64_t arm_cnt = -1;
    int64_t arm_fd0 = -1;
    IMapper::MetadataType mt_arm{ hidl_string("arm.graphics.ArmMetadataType"), 1 };
    mapper.get()->get(imp, mt_arm, [&](Error e, const hidl_vec<uint8_t> &v) {
        arm_err = e;
        arm_sz = v.mSize;
        if (v.mBuffer && v.mSize == 16U) {
            std::memcpy(&arm_cnt, v.mBuffer + 0U, 8U);
            std::memcpy(&arm_fd0, v.mBuffer + 8U, 8U);
        }
    });
    if (arm_err != Error::NONE || arm_sz != 16U || arm_cnt != 1 || arm_fd0 != imp_meta.dmabuf_fd) return -9;

    /* Vendor Xring PLANE_FDS (value=1) -> Error::NONE + identical raw 16B */
    Error xr_err = Error::UNSUPPORTED;
    uint32_t xr_sz = 0U;
    int64_t xr_cnt = -1;
    int64_t xr_fd0 = -1;
    IMapper::MetadataType mt_xr{ hidl_string("xring.graphics.XringMetadataType"), 1 };
    mapper.get()->get(imp, mt_xr, [&](Error e, const hidl_vec<uint8_t> &v) {
        xr_err = e;
        xr_sz = v.mSize;
        if (v.mBuffer && v.mSize == 16U) {
            std::memcpy(&xr_cnt, v.mBuffer + 0U, 8U);
            std::memcpy(&xr_fd0, v.mBuffer + 8U, 8U);
        }
    });
    if (xr_err != Error::NONE || xr_sz != 16U || xr_cnt != 1 || xr_fd0 != imp_meta.dmabuf_fd) return -10;

    /* ArmMetadataType FORMAT_DATATYPE (value=2) -> Error::NONE + raw 8B u64(0) */
    Error dt_err = Error::UNSUPPORTED;
    uint32_t dt_sz = 0U;
    uint64_t dt_val = 99ULL;
    IMapper::MetadataType mt_dt{ hidl_string("arm.graphics.ArmMetadataType"), 2 };
    mapper.get()->get(imp, mt_dt, [&](Error e, const hidl_vec<uint8_t> &v) {
        dt_err = e;
        dt_sz = v.mSize;
        if (v.mBuffer && v.mSize == 8U) {
            std::memcpy(&dt_val, v.mBuffer, 8U);
        }
    });
    if (dt_err != Error::NONE || dt_sz != 8U || dt_val != 0ULL) return -17;

    /* Vendor Xring VPU_CROP (value=3) continues to return Error::UNSUPPORTED */
    Error xrcrop_err = Error::NONE;
    uint32_t xrcrop_sz = 999U;
    IMapper::MetadataType mt_xrcrop{ hidl_string("xring.graphics.XringMetadataType"), 3 };
    mapper.get()->get(imp, mt_xrcrop, [&](Error e, const hidl_vec<uint8_t> &v) {
        xrcrop_err = e;
        xrcrop_sz = v.mSize;
    });
    if (xrcrop_err != Error::UNSUPPORTED || xrcrop_sz != 0U) return -18;

    /* Empty metadataType.name also returns Error::UNSUPPORTED */
    Error empty_err = Error::NONE;
    IMapper::MetadataType mt_empty{ hidl_string(""), 1 };
    mapper.get()->get(imp, mt_empty, [&](Error e, const hidl_vec<uint8_t> &) { empty_err = e; });
    if (empty_err != Error::UNSUPPORTED) return -11;

    /* StandardMetadataType::BUFFER_ID (value=1) continues to return Error::NONE + 77B */
    Error std_err = Error::UNSUPPORTED;
    uint32_t std_sz = 0U;
    IMapper::MetadataType mt_std{ hidl_string("android.hardware.graphics.common.StandardMetadataType"), 1 };
    mapper.get()->get(imp, mt_std, [&](Error e, const hidl_vec<uint8_t> &v) {
        std_err = e;
        std_sz = v.mSize;
    });
    if (std_err != Error::NONE || std_sz != 77U) return -12;

    /* Bug #3B regression check: StandardMetadataType::STRIDE (23 = 0x17) + legacy fallback (24) */
    Error stride23_err = Error::UNSUPPORTED;
    uint32_t stride23_sz = 0U;
    uint64_t stride23_id = 0ULL;
    uint32_t stride23_val = 0U;
    IMapper::MetadataType mt_s23{ hidl_string("android.hardware.graphics.common.StandardMetadataType"), 23 };
    mapper.get()->get(imp, mt_s23, [&](Error e, const hidl_vec<uint8_t> &v) {
        stride23_err = e;
        stride23_sz = v.mSize;
        if (v.mBuffer && v.mSize == 73U) {
            std::memcpy(&stride23_id, v.mBuffer + 61U, 8U);
            std::memcpy(&stride23_val, v.mBuffer + 69U, 4U);
        }
    });
    if (stride23_err != Error::NONE || stride23_sz != 73U || stride23_id != 23ULL || stride23_val != 64U) {
        return -14;
    }

    Error stride24_err = Error::UNSUPPORTED;
    uint32_t stride24_sz = 0U;
    uint32_t stride24_val = 0U;
    IMapper::MetadataType mt_s24{ hidl_string("android.hardware.graphics.common.StandardMetadataType"), 24 };
    mapper.get()->get(imp, mt_s24, [&](Error e, const hidl_vec<uint8_t> &v) {
        stride24_err = e;
        stride24_sz = v.mSize;
        if (v.mBuffer && v.mSize == 73U) {
            std::memcpy(&stride24_val, v.mBuffer + 69U, 4U);
        }
    });
    if (stride24_err != Error::NONE || stride24_sz != 73U || stride24_val != 64U) {
        return -15;
    }

    if (mapper.get()->freeBuffer(imp).mVal != Error::NONE) return -13;

    const native_handle *nh = reinterpret_cast<const native_handle *>(raw_nh);
    for (int i = 0; i < nh->numFds; ++i) {
        if (nh->data[i] >= 0) {
            close(nh->data[i]);
        }
    }
    std::free(raw_nh);
    return 0;
}

extern "C" int dijun_test_bionic_shim_hidl_get(void *buf, const char *name, int64_t val,
                                               int32_t *out_err, uint8_t *out_bytes,
                                               size_t cap, size_t *out_len) {
    const dijun_host_shim_callbacks_t *cbs = dijun_host_get_shim_callbacks();
    if (!cbs || dijun_bionic_shim_bind_callbacks(cbs) != 0) {
        return -1;
    }
    using ::android::hardware::graphics::mapper::V4_0::Error;
    using ::android::hardware::graphics::mapper::V4_0::IMapper;
    using ::android::hardware::hidl_string;
    using ::android::hardware::hidl_vec;

    auto mapper = IMapper::getService("default", true);
    if (!mapper.get()) return -2;

    IMapper::MetadataType mt{ hidl_string(name), val };
    if (!name) {
        mt.name.mBuffer = nullptr;
    }
    Error got_err = Error::UNSUPPORTED;
    size_t got_len = 0U;
    mapper.get()->get(buf, mt, [&](Error e, const hidl_vec<uint8_t> &v) {
        got_err = e;
        got_len = v.mSize;
        if (out_bytes && v.mBuffer && v.mSize > 0U && v.mSize <= cap) {
            std::memcpy(out_bytes, v.mBuffer, v.mSize);
        }
    });
    if (out_err) *out_err = static_cast<int32_t>(got_err);
    if (out_len) *out_len = got_len;
    return 0;
}
#endif
