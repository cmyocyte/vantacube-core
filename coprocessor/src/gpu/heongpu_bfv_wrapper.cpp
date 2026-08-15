// HEonGPU BFV C Wrapper for Rust FFI
//
// This provides a C API wrapper around HEonGPU's BFV scheme implementation.
// Enables Rust to call HEonGPU functions through FFI.
//
// The function signatures must match exactly with fhe-dex/coprocessor/src/heongpu/ffi.rs
//
// Build:
//   g++ -shared -fPIC -o libheongpu_bfv_wrapper.so heongpu_bfv_wrapper.cpp \
//       -I/usr/local/include -L/usr/local/lib -lheongpu -lcudart
//
// Author: FHE DEX Team
// License: Apache 2.0

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <memory>
#include <mutex>
#include <atomic>
#include <map>
#include <sstream>

// CUDA headers
#include <cuda_runtime.h>

// HEonGPU headers
#ifdef HEONGPU_AVAILABLE
#include <heongpu/heongpu.hpp>
using namespace heongpu;
#endif

// Error codes (must match Rust HEonGpuError::from_code)
constexpr int32_t HEONGPU_SUCCESS = 0;
constexpr int32_t HEONGPU_ERROR_INVALID_CONTEXT = -1;
constexpr int32_t HEONGPU_ERROR_INVALID_KEY = -2;
constexpr int32_t HEONGPU_ERROR_INVALID_CIPHERTEXT = -3;
constexpr int32_t HEONGPU_ERROR_CUDA = -4;
constexpr int32_t HEONGPU_ERROR_OUT_OF_MEMORY = -5;
constexpr int32_t HEONGPU_ERROR_BUFFER_TOO_SMALL = -6;
constexpr int32_t HEONGPU_ERROR_NOT_INITIALIZED = -7;

// BFV Parameters structure (must match Rust BfvParameters)
struct BfvParameters {
    uint64_t poly_modulus_degree;
    uint64_t plain_modulus;
    int32_t coeff_modulus_count;
    int32_t coeff_modulus_bits[16];
    int32_t security_level;
    int32_t keyswitching_method;
};

// Stream configuration (must match Rust StreamConfig)
struct StreamConfig {
    int32_t num_streams;
    int32_t use_memory_pool;
    uint64_t pool_size_bytes;
};

// Opaque handles
typedef void* ContextHandle;
typedef void* KeyHandle;
typedef void* CiphertextHandle;
typedef void* StreamHandle;

// Global state
static std::atomic<bool> g_initialized{false};
static std::mutex g_init_mutex;

#ifdef HEONGPU_AVAILABLE

// Map security level from int to HEonGPU enum
static sec_level_type get_sec_level(int32_t level) {
    switch (level) {
        case 192: return sec_level_type::sec192;
        case 256: return sec_level_type::sec256;
        default: return sec_level_type::sec128;
    }
}

// Map keyswitching method from int to HEonGPU enum
static keyswitching_type get_ks_type(int32_t method) {
    switch (method) {
        case 1: return keyswitching_type::KEYSWITCHING_METHOD_II;
        default: return keyswitching_type::KEYSWITCHING_METHOD_I;
    }
}

// Context internal structure using HEonGPU 1.1
// Note: HEContext<Scheme::BFV> = std::shared_ptr<HEContextImpl<Scheme::BFV>>
struct ContextInternal {
    HEContext<Scheme::BFV> context;
    std::unique_ptr<HEEncoder<Scheme::BFV>> encoder;
    std::unique_ptr<HEKeyGenerator<Scheme::BFV>> keygen;
    uint64_t poly_degree;
    uint64_t plain_mod;
    int32_t device_id;  // GPU device this context was created on
    int32_t chain_depth; // Actual multiplicative depth (number of Q primes)
    std::unique_ptr<OperatorInternal> op;  // Per-context operator (lazy-init)

    // Get or lazily create the arithmetic operator for this context
    HEOperator<Scheme::BFV>& get_op() {
        if (!op) {
            op = std::make_unique<OperatorInternal>(context, *encoder);
        }
        return op->get();
    }

    ContextInternal(const BfvParameters* p, int32_t dev_id = 0)
        : device_id(dev_id), chain_depth(0) {
        // Create context using HEonGPU 1.1 GenHEContext factory
        // Constructor takes sec_level_type (default sec128)
        context = GenHEContext<Scheme::BFV>(
            get_sec_level(p->security_level)
        );

        context->set_poly_modulus_degree(static_cast<size_t>(p->poly_modulus_degree));

        // Set coefficient modulus from FFI parameters if provided,
        // otherwise fall back to HEonGPU defaults.
        // Convention: coeff_modulus_bits[0..count-2] = Q primes (computation),
        //             coeff_modulus_bits[count-1]    = P prime  (key switching)
        if (p->coeff_modulus_count > 1) {
            std::vector<int> log_Q;
            std::vector<int> log_P;
            int total = p->coeff_modulus_count;
            for (int i = 0; i < total - 1; i++) {
                log_Q.push_back(p->coeff_modulus_bits[i]);
            }
            log_P.push_back(p->coeff_modulus_bits[total - 1]);
            context->set_coeff_modulus_bit_sizes(log_Q, log_P);
            chain_depth = static_cast<int32_t>(log_Q.size());
        } else {
            context->set_coeff_modulus_default_values(1);
            chain_depth = -1; // Unknown (auto-generated)
        }

        context->set_plain_modulus(static_cast<int>(p->plain_modulus));

        try {
            context->generate();
        } catch (const std::exception& e) {
            fprintf(stderr, "[heongpu_bfv_wrapper] Custom coeff modulus failed: %s\n"
                            "Falling back to defaults\n", e.what());
            // Reset and try with defaults
            context = GenHEContext<Scheme::BFV>(get_sec_level(p->security_level));
            context->set_poly_modulus_degree(static_cast<size_t>(p->poly_modulus_degree));
            context->set_coeff_modulus_default_values(1);
            context->set_plain_modulus(static_cast<int>(p->plain_modulus));
            context->generate();
            chain_depth = -1;
        }

        // Create encoder and key generator
        encoder = std::make_unique<HEEncoder<Scheme::BFV>>(context);
        keygen = std::make_unique<HEKeyGenerator<Scheme::BFV>>(context);

        poly_degree = p->poly_modulus_degree;
        plain_mod = p->plain_modulus;
    }
};

// Key types
enum class KeyType {
    Secret = 0,
    Public = 1,
    Relin = 2,
    Galois = 3
};

struct KeyInternal {
    KeyType type;
    std::unique_ptr<Secretkey<Scheme::BFV>> secret;
    std::unique_ptr<Publickey<Scheme::BFV>> pub;
    std::unique_ptr<Relinkey<Scheme::BFV>> relin;
    std::unique_ptr<Galoiskey<Scheme::BFV>> galois;
};

struct CiphertextInternal {
    Ciphertext<Scheme::BFV> ct;
    size_t slot_count;

    CiphertextInternal() : slot_count(0) {}
    CiphertextInternal(HEContext<Scheme::BFV>& ctx) : ct(ctx), slot_count(0) {}
};

// Helper to get operator - use HEArithmeticOperator which has public constructor
// Store in context to avoid recreating
struct OperatorInternal {
    std::unique_ptr<HEArithmeticOperator<Scheme::BFV>> arith_op;

    OperatorInternal(HEContext<Scheme::BFV>& ctx, HEEncoder<Scheme::BFV>& enc) {
        arith_op = std::make_unique<HEArithmeticOperator<Scheme::BFV>>(ctx, enc);
    }

    HEOperator<Scheme::BFV>& get() { return *arith_op; }
};

// Operator access is now per-context via ContextInternal::get_op().
// No global mutex or map needed — the batch orchestrator sequences
// all FHE operations on a given context externally.
static inline HEOperator<Scheme::BFV>& get_operator(ContextInternal* ctx) {
    return ctx->get_op();
}

#endif // HEONGPU_AVAILABLE

// =========================================================================
// C API Functions
// =========================================================================
extern "C" {

// =========================================================================
// Global Initialization
// =========================================================================

int32_t heongpu_global_init() {
#ifdef HEONGPU_AVAILABLE
    std::lock_guard<std::mutex> lock(g_init_mutex);
    if (g_initialized) {
        return HEONGPU_SUCCESS;
    }

    // Initialize CUDA
    int device_count = 0;
    cudaError_t err = cudaGetDeviceCount(&device_count);
    if (err != cudaSuccess || device_count == 0) {
        return HEONGPU_ERROR_CUDA;
    }

    // Set device 0 as default
    err = cudaSetDevice(0);
    if (err != cudaSuccess) {
        return HEONGPU_ERROR_CUDA;
    }

    g_initialized = true;
    return HEONGPU_SUCCESS;
#else
    return HEONGPU_ERROR_NOT_INITIALIZED;
#endif
}

void heongpu_global_cleanup() {
#ifdef HEONGPU_AVAILABLE
    std::lock_guard<std::mutex> lock(g_init_mutex);
    if (g_initialized) {
        cudaDeviceReset();
        g_initialized = false;
    }
#endif
}

int32_t heongpu_get_gpu_count() {
#ifdef HEONGPU_AVAILABLE
    int count = 0;
    cudaError_t err = cudaGetDeviceCount(&count);
    if (err != cudaSuccess) {
        return 0;
    }
    return count;
#else
    return 0;
#endif
}

int32_t heongpu_get_gpu_name(int32_t device_idx, char* buffer, uint64_t buffer_size) {
#ifdef HEONGPU_AVAILABLE
    cudaDeviceProp prop;
    cudaError_t err = cudaGetDeviceProperties(&prop, device_idx);
    if (err != cudaSuccess) {
        return HEONGPU_ERROR_CUDA;
    }
    strncpy(buffer, prop.name, buffer_size - 1);
    buffer[buffer_size - 1] = '\0';
    return HEONGPU_SUCCESS;
#else
    return HEONGPU_ERROR_NOT_INITIALIZED;
#endif
}

// =========================================================================
// Context Management
// =========================================================================

ContextHandle heongpu_context_create(const BfvParameters* params) {
#ifdef HEONGPU_AVAILABLE
    if (!g_initialized || !params) {
        return nullptr;
    }

    try {
        auto* ctx = new ContextInternal(params);
        return static_cast<ContextHandle>(ctx);
    } catch (...) {
        return nullptr;
    }
#else
    return nullptr;
#endif
}

void heongpu_context_destroy(ContextHandle ctx) {
#ifdef HEONGPU_AVAILABLE
    if (ctx) {
        auto* ctx_internal = static_cast<ContextInternal*>(ctx);

        // Remove operator from cache
        {
            std::lock_guard<std::mutex> lock(g_op_mutex);
            g_operators.erase(ctx_internal);
        }

        delete ctx_internal;
    }
#endif
}

uint64_t heongpu_context_get_poly_degree(ContextHandle ctx) {
#ifdef HEONGPU_AVAILABLE
    if (!ctx) return 0;
    return static_cast<ContextInternal*>(ctx)->poly_degree;
#else
    return 0;
#endif
}

uint64_t heongpu_context_get_plain_modulus(ContextHandle ctx) {
#ifdef HEONGPU_AVAILABLE
    if (!ctx) return 0;
    return static_cast<ContextInternal*>(ctx)->plain_mod;
#else
    return 0;
#endif
}

int32_t heongpu_context_get_chain_depth(ContextHandle ctx) {
#ifdef HEONGPU_AVAILABLE
    if (!ctx) return -1;
    return static_cast<ContextInternal*>(ctx)->chain_depth;
#else
    return -1;
#endif
}

// =========================================================================
// Key Generation
// =========================================================================

KeyHandle heongpu_keygen_secret(ContextHandle ctx) {
#ifdef HEONGPU_AVAILABLE
    if (!ctx) return nullptr;

    try {
        auto* context = static_cast<ContextInternal*>(ctx);
        auto* key = new KeyInternal();
        key->type = KeyType::Secret;
        key->secret = std::make_unique<Secretkey<Scheme::BFV>>(context->context);

        context->keygen->generate_secret_key(*key->secret);

        return static_cast<KeyHandle>(key);
    } catch (...) {
        return nullptr;
    }
#else
    return nullptr;
#endif
}

KeyHandle heongpu_keygen_public(ContextHandle ctx, KeyHandle secret_key) {
#ifdef HEONGPU_AVAILABLE
    if (!ctx || !secret_key) return nullptr;

    try {
        auto* context = static_cast<ContextInternal*>(ctx);
        auto* sk = static_cast<KeyInternal*>(secret_key);

        if (sk->type != KeyType::Secret || !sk->secret) {
            return nullptr;
        }

        // Ensure keygen allocates on the context's device
        cudaSetDevice(context->device_id);

        auto* key = new KeyInternal();
        key->type = KeyType::Public;
        key->pub = std::make_unique<Publickey<Scheme::BFV>>(context->context);

        context->keygen->generate_public_key(*key->pub, *sk->secret);

        return static_cast<KeyHandle>(key);
    } catch (...) {
        return nullptr;
    }
#else
    return nullptr;
#endif
}

KeyHandle heongpu_keygen_relin(ContextHandle ctx, KeyHandle secret_key) {
#ifdef HEONGPU_AVAILABLE
    if (!ctx || !secret_key) return nullptr;

    try {
        auto* context = static_cast<ContextInternal*>(ctx);
        auto* sk = static_cast<KeyInternal*>(secret_key);

        if (sk->type != KeyType::Secret || !sk->secret) {
            return nullptr;
        }

        // Ensure keygen allocates on the context's device
        cudaSetDevice(context->device_id);

        auto* key = new KeyInternal();
        key->type = KeyType::Relin;
        key->relin = std::make_unique<Relinkey<Scheme::BFV>>(context->context);

        context->keygen->generate_relin_key(*key->relin, *sk->secret);

        return static_cast<KeyHandle>(key);
    } catch (...) {
        return nullptr;
    }
#else
    return nullptr;
#endif
}

KeyHandle heongpu_keygen_galois(ContextHandle ctx, KeyHandle secret_key) {
#ifdef HEONGPU_AVAILABLE
    if (!ctx || !secret_key) return nullptr;

    try {
        auto* context = static_cast<ContextInternal*>(ctx);
        auto* sk = static_cast<KeyInternal*>(secret_key);

        if (sk->type != KeyType::Secret || !sk->secret) {
            return nullptr;
        }

        // Ensure keygen allocates on the context's device
        cudaSetDevice(context->device_id);

        auto* key = new KeyInternal();
        key->type = KeyType::Galois;

        // Build shift_vec with all power-of-2 rotations (positive AND negative)
        // up to N/2. The default Galoiskey only supports rotations in [-255, 255]
        // (MAX_SHIFT=8). For SIMD prefix sums on 512+ buckets, we need
        // larger rotations (e.g., 256, 512, 1024, ...).
        // Both directions are needed: positive for prefix/suffix sums,
        // negative for broadcast (rotate_right).
        int n_half = static_cast<int>(context->poly_degree) / 2;
        std::vector<int> shift_vec;
        for (int shift = 1; shift < n_half; shift *= 2) {
            shift_vec.push_back(shift);
            shift_vec.push_back(-shift);
        }
        key->galois = std::make_unique<Galoiskey<Scheme::BFV>>(context->context, shift_vec);

        context->keygen->generate_galois_key(*key->galois, *sk->secret);

        return static_cast<KeyHandle>(key);
    } catch (...) {
        return nullptr;
    }
#else
    return nullptr;
#endif
}

void heongpu_key_destroy(KeyHandle key) {
#ifdef HEONGPU_AVAILABLE
    if (key) {
        delete static_cast<KeyInternal*>(key);
    }
#endif
}

int32_t heongpu_key_serialize(
    KeyHandle key,
    uint8_t* buffer,
    uint64_t buffer_size,
    uint64_t* actual_size
) {
#ifdef HEONGPU_AVAILABLE
    if (!key || !actual_size) {
        return HEONGPU_ERROR_INVALID_KEY;
    }

    try {
        auto* k = static_cast<KeyInternal*>(key);

        // Serialize via save() to a stringstream
        std::stringstream ss;
        switch (k->type) {
            case KeyType::Secret:
                if (!k->secret) return HEONGPU_ERROR_INVALID_KEY;
                k->secret->save(ss);
                break;
            case KeyType::Public:
                if (!k->pub) return HEONGPU_ERROR_INVALID_KEY;
                k->pub->save(ss);
                break;
            case KeyType::Relin:
                if (!k->relin) return HEONGPU_ERROR_INVALID_KEY;
                k->relin->save(ss);
                break;
            case KeyType::Galois:
                if (!k->galois) return HEONGPU_ERROR_INVALID_KEY;
                k->galois->save(ss);
                break;
            default:
                return HEONGPU_ERROR_INVALID_KEY;
        }

        std::string data = ss.str();
        *actual_size = static_cast<uint64_t>(data.size());

        // Size query: buffer is null or too small
        if (!buffer || buffer_size < data.size()) {
            return HEONGPU_ERROR_BUFFER_TOO_SMALL;
        }

        std::memcpy(buffer, data.data(), data.size());
        return HEONGPU_SUCCESS;
    } catch (...) {
        return HEONGPU_ERROR_CUDA;
    }
#else
    return HEONGPU_ERROR_NOT_INITIALIZED;
#endif
}

KeyHandle heongpu_key_deserialize(
    ContextHandle ctx,
    int32_t key_type,
    const uint8_t* data,
    uint64_t data_size
) {
#ifdef HEONGPU_AVAILABLE
    if (!ctx || !data || data_size == 0) {
        return nullptr;
    }

    try {
        auto* context = static_cast<ContextInternal*>(ctx);

        // Ensure CUDA operations target the context's device.
        // HEonGPU key constructors and load() allocate GPU memory on the
        // current CUDA device. Without this, keys always land on device 0.
        cudaSetDevice(context->device_id);

        std::stringstream ss(std::string(reinterpret_cast<const char*>(data), data_size));

        auto* key = new KeyInternal();
        key->type = static_cast<KeyType>(key_type);

        switch (key->type) {
            case KeyType::Secret:
                key->secret = std::make_unique<Secretkey<Scheme::BFV>>();
                key->secret->load(ss);
                break;
            case KeyType::Public:
                key->pub = std::make_unique<Publickey<Scheme::BFV>>();
                key->pub->load(ss);
                break;
            case KeyType::Relin:
                key->relin = std::make_unique<Relinkey<Scheme::BFV>>();
                key->relin->load(ss);
                break;
            case KeyType::Galois:
                key->galois = std::make_unique<Galoiskey<Scheme::BFV>>();
                key->galois->load(ss);
                break;
            default:
                delete key;
                return nullptr;
        }

        return static_cast<KeyHandle>(key);
    } catch (...) {
        return nullptr;
    }
#else
    return nullptr;
#endif
}

// =========================================================================
// Encryption / Decryption
// =========================================================================

CiphertextHandle heongpu_encrypt(
    ContextHandle ctx,
    KeyHandle public_key,
    const uint64_t* plaintext,
    uint64_t plaintext_count
) {
#ifdef HEONGPU_AVAILABLE
    if (!ctx || !public_key || !plaintext || plaintext_count == 0) {
        return nullptr;
    }

    try {
        auto* context = static_cast<ContextInternal*>(ctx);
        auto* pk = static_cast<KeyInternal*>(public_key);

        if (pk->type != KeyType::Public || !pk->pub) {
            return nullptr;
        }

        // Ensure encryption allocates on the context's device
        cudaSetDevice(context->device_id);

        auto* ct = new CiphertextInternal(context->context);
        ct->slot_count = plaintext_count;

        // Encode plaintext
        std::vector<uint64_t> values(plaintext, plaintext + plaintext_count);
        Plaintext<Scheme::BFV> pt(context->context);
        context->encoder->encode(pt, values);

        // Encrypt
        HEEncryptor<Scheme::BFV> encryptor(context->context, *pk->pub);
        encryptor.encrypt(ct->ct, pt);

        return static_cast<CiphertextHandle>(ct);
    } catch (...) {
        return nullptr;
    }
#else
    return nullptr;
#endif
}

CiphertextHandle heongpu_encrypt_symmetric(
    ContextHandle ctx,
    KeyHandle secret_key,
    const uint64_t* plaintext,
    uint64_t plaintext_count
) {
#ifdef HEONGPU_AVAILABLE
    // Note: HEonGPU 1.1 HEEncryptor only takes public key, no symmetric mode
    // For symmetric encryption, we'd need to generate a public key from secret
    // For now, return nullptr to indicate this isn't supported
    return nullptr;
#else
    return nullptr;
#endif
}

int32_t heongpu_decrypt(
    ContextHandle ctx,
    KeyHandle secret_key,
    CiphertextHandle ciphertext,
    uint64_t* plaintext,
    uint64_t plaintext_count
) {
#ifdef HEONGPU_AVAILABLE
    if (!ctx || !secret_key || !ciphertext || !plaintext) {
        return HEONGPU_ERROR_INVALID_CIPHERTEXT;
    }

    try {
        auto* context = static_cast<ContextInternal*>(ctx);
        cudaSetDevice(context->device_id);
        auto* sk = static_cast<KeyInternal*>(secret_key);
        auto* ct = static_cast<CiphertextInternal*>(ciphertext);

        if (sk->type != KeyType::Secret || !sk->secret) {
            return HEONGPU_ERROR_INVALID_KEY;
        }

        // Decrypt
        HEDecryptor<Scheme::BFV> decryptor(context->context, *sk->secret);
        Plaintext<Scheme::BFV> pt(context->context);
        decryptor.decrypt(pt, ct->ct);

        // Decode
        std::vector<uint64_t> values;
        context->encoder->decode(values, pt);

        // Copy to output
        size_t copy_count = std::min(static_cast<size_t>(plaintext_count), values.size());
        for (size_t i = 0; i < copy_count; i++) {
            plaintext[i] = values[i];
        }

        return HEONGPU_SUCCESS;
    } catch (...) {
        return HEONGPU_ERROR_CUDA;
    }
#else
    return HEONGPU_ERROR_NOT_INITIALIZED;
#endif
}

void heongpu_ciphertext_destroy(CiphertextHandle ct) {
#ifdef HEONGPU_AVAILABLE
    if (ct) {
        delete static_cast<CiphertextInternal*>(ct);
    }
#endif
}

int32_t heongpu_ciphertext_serialize(
    CiphertextHandle ct,
    uint8_t* buffer,
    uint64_t buffer_size,
    uint64_t* actual_size
) {
#ifdef HEONGPU_AVAILABLE
    if (!ct || !actual_size) {
        return HEONGPU_ERROR_INVALID_CIPHERTEXT;
    }

    try {
        auto* c = static_cast<CiphertextInternal*>(ct);

        std::stringstream ss;
        c->ct.save(ss);
        std::string data = ss.str();

        // Prepend slot_count (8 bytes) so we can restore it on deserialize
        uint64_t sc = static_cast<uint64_t>(c->slot_count);
        uint64_t total_size = 8 + data.size();
        *actual_size = total_size;

        if (!buffer || buffer_size < total_size) {
            return HEONGPU_ERROR_BUFFER_TOO_SMALL;
        }

        std::memcpy(buffer, &sc, 8);
        std::memcpy(buffer + 8, data.data(), data.size());
        return HEONGPU_SUCCESS;
    } catch (...) {
        return HEONGPU_ERROR_CUDA;
    }
#else
    return HEONGPU_ERROR_NOT_INITIALIZED;
#endif
}

CiphertextHandle heongpu_ciphertext_deserialize(
    ContextHandle ctx,
    const uint8_t* data,
    uint64_t data_size
) {
#ifdef HEONGPU_AVAILABLE
    if (!ctx || !data || data_size < 8) {
        return nullptr;
    }

    try {
        auto* context = static_cast<ContextInternal*>(ctx);

        // Read slot_count from first 8 bytes
        uint64_t sc = 0;
        std::memcpy(&sc, data, 8);

        // Load ciphertext from remaining bytes
        std::stringstream ss(std::string(reinterpret_cast<const char*>(data + 8), data_size - 8));

        auto* result = new CiphertextInternal(context->context);
        result->ct.load(ss);
        result->slot_count = static_cast<size_t>(sc);

        return static_cast<CiphertextHandle>(result);
    } catch (...) {
        return nullptr;
    }
#else
    return nullptr;
#endif
}

CiphertextHandle heongpu_ciphertext_copy(
    ContextHandle ctx,
    CiphertextHandle src
) {
#ifdef HEONGPU_AVAILABLE
    if (!ctx || !src) {
        return nullptr;
    }

    try {
        auto* context = static_cast<ContextInternal*>(ctx);
        auto* ct_src = static_cast<CiphertextInternal*>(src);

        auto* result = new CiphertextInternal(context->context);
        result->ct = ct_src->ct;  // Copy the ciphertext data
        result->slot_count = ct_src->slot_count;

        return static_cast<CiphertextHandle>(result);
    } catch (...) {
        return nullptr;
    }
#else
    return nullptr;
#endif
}

// =========================================================================
// Arithmetic Operations (Single)
// =========================================================================

CiphertextHandle heongpu_add(
    ContextHandle ctx,
    CiphertextHandle a,
    CiphertextHandle b,
    StreamHandle stream
) {
#ifdef HEONGPU_AVAILABLE
    if (!ctx || !a || !b) return nullptr;

    try {
        auto* context = static_cast<ContextInternal*>(ctx);
        cudaSetDevice(context->device_id);
        auto* ct_a = static_cast<CiphertextInternal*>(a);
        auto* ct_b = static_cast<CiphertextInternal*>(b);

        auto* result = new CiphertextInternal(context->context);
        result->slot_count = std::max(ct_a->slot_count, ct_b->slot_count);

        ExecutionOptions opts;
        if (stream) {
            opts.set_stream(static_cast<cudaStream_t>(stream));
        }

        get_operator(context).add(ct_a->ct, ct_b->ct, result->ct, opts);

        return static_cast<CiphertextHandle>(result);
    } catch (...) {
        return nullptr;
    }
#else
    return nullptr;
#endif
}

CiphertextHandle heongpu_sub(
    ContextHandle ctx,
    CiphertextHandle a,
    CiphertextHandle b,
    StreamHandle stream
) {
#ifdef HEONGPU_AVAILABLE
    if (!ctx || !a || !b) return nullptr;

    try {
        auto* context = static_cast<ContextInternal*>(ctx);
        cudaSetDevice(context->device_id);
        auto* ct_a = static_cast<CiphertextInternal*>(a);
        auto* ct_b = static_cast<CiphertextInternal*>(b);

        auto* result = new CiphertextInternal(context->context);
        result->slot_count = std::max(ct_a->slot_count, ct_b->slot_count);

        ExecutionOptions opts;
        if (stream) {
            opts.set_stream(static_cast<cudaStream_t>(stream));
        }

        get_operator(context).sub(ct_a->ct, ct_b->ct, result->ct, opts);

        return static_cast<CiphertextHandle>(result);
    } catch (...) {
        return nullptr;
    }
#else
    return nullptr;
#endif
}

CiphertextHandle heongpu_mul(
    ContextHandle ctx,
    CiphertextHandle a,
    CiphertextHandle b,
    KeyHandle relin_key,
    StreamHandle stream
) {
#ifdef HEONGPU_AVAILABLE
    if (!ctx || !a || !b || !relin_key) return nullptr;

    try {
        auto* context = static_cast<ContextInternal*>(ctx);
        cudaSetDevice(context->device_id);
        auto* ct_a = static_cast<CiphertextInternal*>(a);
        auto* ct_b = static_cast<CiphertextInternal*>(b);
        auto* rk = static_cast<KeyInternal*>(relin_key);

        if (rk->type != KeyType::Relin || !rk->relin) {
            return nullptr;
        }

        auto* result = new CiphertextInternal(context->context);
        result->slot_count = std::max(ct_a->slot_count, ct_b->slot_count);

        ExecutionOptions opts;
        if (stream) {
            opts.set_stream(static_cast<cudaStream_t>(stream));
        }

        auto& op = get_operator(context);

        // Multiply
        Ciphertext<Scheme::BFV> temp(context->context);
        op.multiply(ct_a->ct, ct_b->ct, temp, opts);

        // Relinearize
        op.relinearize_inplace(temp, *rk->relin, opts);

        result->ct = std::move(temp);

        return static_cast<CiphertextHandle>(result);
    } catch (...) {
        return nullptr;
    }
#else
    return nullptr;
#endif
}

CiphertextHandle heongpu_negate(
    ContextHandle ctx,
    CiphertextHandle a,
    StreamHandle stream
) {
#ifdef HEONGPU_AVAILABLE
    if (!ctx || !a) return nullptr;

    try {
        auto* context = static_cast<ContextInternal*>(ctx);
        cudaSetDevice(context->device_id);
        auto* ct_a = static_cast<CiphertextInternal*>(a);

        auto* result = new CiphertextInternal(context->context);
        result->slot_count = ct_a->slot_count;

        ExecutionOptions opts;
        if (stream) {
            opts.set_stream(static_cast<cudaStream_t>(stream));
        }

        get_operator(context).negate(ct_a->ct, result->ct, opts);

        return static_cast<CiphertextHandle>(result);
    } catch (...) {
        return nullptr;
    }
#else
    return nullptr;
#endif
}

CiphertextHandle heongpu_add_plain(
    ContextHandle ctx,
    CiphertextHandle a,
    const uint64_t* plain,
    uint64_t plain_count,
    StreamHandle stream
) {
#ifdef HEONGPU_AVAILABLE
    if (!ctx || !a || !plain) return nullptr;

    try {
        auto* context = static_cast<ContextInternal*>(ctx);
        cudaSetDevice(context->device_id);
        auto* ct_a = static_cast<CiphertextInternal*>(a);

        auto* result = new CiphertextInternal(context->context);
        result->slot_count = ct_a->slot_count;

        // Encode plaintext
        std::vector<uint64_t> values(plain, plain + plain_count);
        Plaintext<Scheme::BFV> pt(context->context);
        context->encoder->encode(pt, values);

        ExecutionOptions opts;
        if (stream) {
            opts.set_stream(static_cast<cudaStream_t>(stream));
        }

        get_operator(context).add_plain(ct_a->ct, pt, result->ct, opts);

        return static_cast<CiphertextHandle>(result);
    } catch (...) {
        return nullptr;
    }
#else
    return nullptr;
#endif
}

CiphertextHandle heongpu_mul_plain(
    ContextHandle ctx,
    CiphertextHandle a,
    const uint64_t* plain,
    uint64_t plain_count,
    StreamHandle stream
) {
#ifdef HEONGPU_AVAILABLE
    if (!ctx || !a || !plain) return nullptr;

    try {
        auto* context = static_cast<ContextInternal*>(ctx);
        cudaSetDevice(context->device_id);
        auto* ct_a = static_cast<CiphertextInternal*>(a);

        auto* result = new CiphertextInternal(context->context);
        result->slot_count = ct_a->slot_count;

        // Encode plaintext
        std::vector<uint64_t> values(plain, plain + plain_count);
        Plaintext<Scheme::BFV> pt(context->context);
        context->encoder->encode(pt, values);

        ExecutionOptions opts;
        if (stream) {
            opts.set_stream(static_cast<cudaStream_t>(stream));
        }

        get_operator(context).multiply_plain(ct_a->ct, pt, result->ct, opts);

        return static_cast<CiphertextHandle>(result);
    } catch (...) {
        return nullptr;
    }
#else
    return nullptr;
#endif
}

// =========================================================================
// Batched Operations (Multi-Stream Parallel)
// =========================================================================

int32_t heongpu_add_batch(
    ContextHandle ctx,
    const CiphertextHandle* a,
    const CiphertextHandle* b,
    CiphertextHandle* results,
    uint64_t count,
    const StreamHandle* streams,
    int32_t num_streams
) {
#ifdef HEONGPU_AVAILABLE
    if (!ctx || !a || !b || !results || count == 0) {
        return HEONGPU_ERROR_INVALID_CIPHERTEXT;
    }

    try {
        auto* context = static_cast<ContextInternal*>(ctx);
        cudaSetDevice(context->device_id);
        auto& op = get_operator(context);

        // PHASE 1: Pre-allocate all result ciphertexts
        // This prevents memory allocation from serializing GPU operations
        std::vector<CiphertextInternal*> result_ptrs(count);
        for (uint64_t i = 0; i < count; i++) {
            result_ptrs[i] = new CiphertextInternal(context->context);
            auto* ct_a = static_cast<CiphertextInternal*>(a[i]);
            auto* ct_b = static_cast<CiphertextInternal*>(b[i]);
            result_ptrs[i]->slot_count = std::max(ct_a->slot_count, ct_b->slot_count);
        }

        // PHASE 2: Launch all operations on streams (truly async)
        for (uint64_t i = 0; i < count; i++) {
            auto* ct_a = static_cast<CiphertextInternal*>(a[i]);
            auto* ct_b = static_cast<CiphertextInternal*>(b[i]);

            if (!ct_a || !ct_b) {
                // Clean up on error
                for (uint64_t j = 0; j < count; j++) {
                    delete result_ptrs[j];
                }
                return HEONGPU_ERROR_INVALID_CIPHERTEXT;
            }

            ExecutionOptions opts;
            if (streams && num_streams > 0) {
                opts.set_stream(static_cast<cudaStream_t>(streams[i % num_streams]));
            }

            op.add(ct_a->ct, ct_b->ct, result_ptrs[i]->ct, opts);
        }

        // PHASE 3: Synchronize all streams
        if (streams && num_streams > 0) {
            for (int32_t i = 0; i < num_streams; i++) {
                cudaStreamSynchronize(static_cast<cudaStream_t>(streams[i]));
            }
        }

        // Copy results to output array
        for (uint64_t i = 0; i < count; i++) {
            results[i] = static_cast<CiphertextHandle>(result_ptrs[i]);
        }

        return HEONGPU_SUCCESS;
    } catch (...) {
        return HEONGPU_ERROR_CUDA;
    }
#else
    return HEONGPU_ERROR_NOT_INITIALIZED;
#endif
}

int32_t heongpu_sub_batch(
    ContextHandle ctx,
    const CiphertextHandle* a,
    const CiphertextHandle* b,
    CiphertextHandle* results,
    uint64_t count,
    const StreamHandle* streams,
    int32_t num_streams
) {
#ifdef HEONGPU_AVAILABLE
    if (!ctx || !a || !b || !results || count == 0) {
        return HEONGPU_ERROR_INVALID_CIPHERTEXT;
    }

    try {
        auto* context = static_cast<ContextInternal*>(ctx);
        cudaSetDevice(context->device_id);
        auto& op = get_operator(context);

        // PHASE 1: Pre-allocate all result ciphertexts
        std::vector<CiphertextInternal*> result_ptrs(count);
        for (uint64_t i = 0; i < count; i++) {
            result_ptrs[i] = new CiphertextInternal(context->context);
            auto* ct_a = static_cast<CiphertextInternal*>(a[i]);
            auto* ct_b = static_cast<CiphertextInternal*>(b[i]);
            result_ptrs[i]->slot_count = std::max(ct_a->slot_count, ct_b->slot_count);
        }

        // PHASE 2: Launch all operations on streams (truly async)
        for (uint64_t i = 0; i < count; i++) {
            auto* ct_a = static_cast<CiphertextInternal*>(a[i]);
            auto* ct_b = static_cast<CiphertextInternal*>(b[i]);

            if (!ct_a || !ct_b) {
                for (uint64_t j = 0; j < count; j++) {
                    delete result_ptrs[j];
                }
                return HEONGPU_ERROR_INVALID_CIPHERTEXT;
            }

            ExecutionOptions opts;
            if (streams && num_streams > 0) {
                opts.set_stream(static_cast<cudaStream_t>(streams[i % num_streams]));
            }

            op.sub(ct_a->ct, ct_b->ct, result_ptrs[i]->ct, opts);
        }

        // PHASE 3: Synchronize all streams
        if (streams && num_streams > 0) {
            for (int32_t i = 0; i < num_streams; i++) {
                cudaStreamSynchronize(static_cast<cudaStream_t>(streams[i]));
            }
        }

        // Copy results to output array
        for (uint64_t i = 0; i < count; i++) {
            results[i] = static_cast<CiphertextHandle>(result_ptrs[i]);
        }

        return HEONGPU_SUCCESS;
    } catch (...) {
        return HEONGPU_ERROR_CUDA;
    }
#else
    return HEONGPU_ERROR_NOT_INITIALIZED;
#endif
}

int32_t heongpu_mul_batch(
    ContextHandle ctx,
    const CiphertextHandle* a,
    const CiphertextHandle* b,
    CiphertextHandle* results,
    uint64_t count,
    KeyHandle relin_key,
    const StreamHandle* streams,
    int32_t num_streams
) {
#ifdef HEONGPU_AVAILABLE
    if (!ctx || !a || !b || !results || !relin_key || count == 0) {
        return HEONGPU_ERROR_INVALID_CIPHERTEXT;
    }

    try {
        auto* context = static_cast<ContextInternal*>(ctx);
        cudaSetDevice(context->device_id);
        auto* rk = static_cast<KeyInternal*>(relin_key);
        auto& op = get_operator(context);

        if (rk->type != KeyType::Relin || !rk->relin) {
            return HEONGPU_ERROR_INVALID_KEY;
        }

        // PHASE 1: Pre-allocate all result ciphertexts
        std::vector<CiphertextInternal*> result_ptrs(count);
        for (uint64_t i = 0; i < count; i++) {
            result_ptrs[i] = new CiphertextInternal(context->context);
            auto* ct_a = static_cast<CiphertextInternal*>(a[i]);
            auto* ct_b = static_cast<CiphertextInternal*>(b[i]);
            result_ptrs[i]->slot_count = std::max(ct_a->slot_count, ct_b->slot_count);
        }

        // PHASE 2: Launch all operations on streams (truly async)
        for (uint64_t i = 0; i < count; i++) {
            auto* ct_a = static_cast<CiphertextInternal*>(a[i]);
            auto* ct_b = static_cast<CiphertextInternal*>(b[i]);

            if (!ct_a || !ct_b) {
                for (uint64_t j = 0; j < count; j++) {
                    delete result_ptrs[j];
                }
                return HEONGPU_ERROR_INVALID_CIPHERTEXT;
            }

            ExecutionOptions opts;
            if (streams && num_streams > 0) {
                opts.set_stream(static_cast<cudaStream_t>(streams[i % num_streams]));
            }

            // Multiply and relinearize
            op.multiply(ct_a->ct, ct_b->ct, result_ptrs[i]->ct, opts);
            op.relinearize_inplace(result_ptrs[i]->ct, *rk->relin, opts);
        }

        // PHASE 3: Synchronize all streams
        if (streams && num_streams > 0) {
            for (int32_t i = 0; i < num_streams; i++) {
                cudaStreamSynchronize(static_cast<cudaStream_t>(streams[i]));
            }
        }

        // Copy results to output array
        for (uint64_t i = 0; i < count; i++) {
            results[i] = static_cast<CiphertextHandle>(result_ptrs[i]);
        }

        return HEONGPU_SUCCESS;
    } catch (...) {
        return HEONGPU_ERROR_CUDA;
    }
#else
    return HEONGPU_ERROR_NOT_INITIALIZED;
#endif
}

// =========================================================================
// Rotation Operations
// =========================================================================

CiphertextHandle heongpu_rotate_left(
    ContextHandle ctx,
    CiphertextHandle a,
    int32_t steps,
    KeyHandle galois_key,
    StreamHandle stream
) {
#ifdef HEONGPU_AVAILABLE
    if (!ctx || !a || !galois_key) return nullptr;

    try {
        auto* context = static_cast<ContextInternal*>(ctx);
        cudaSetDevice(context->device_id);
        auto* ct_a = static_cast<CiphertextInternal*>(a);
        auto* gk = static_cast<KeyInternal*>(galois_key);

        if (gk->type != KeyType::Galois || !gk->galois) {
            return nullptr;
        }

        auto* result = new CiphertextInternal(context->context);
        result->slot_count = ct_a->slot_count;

        ExecutionOptions opts;
        if (stream) {
            opts.set_stream(static_cast<cudaStream_t>(stream));
        }

        // HEonGPU 1.1 rotate_rows signature: (input, output, galois_key, steps, opts)
        get_operator(context).rotate_rows(ct_a->ct, result->ct, *gk->galois, steps, opts);

        return static_cast<CiphertextHandle>(result);
    } catch (...) {
        return nullptr;
    }
#else
    return nullptr;
#endif
}

CiphertextHandle heongpu_rotate_right(
    ContextHandle ctx,
    CiphertextHandle a,
    int32_t steps,
    KeyHandle galois_key,
    StreamHandle stream
) {
    // Rotate right = rotate left by -steps
    return heongpu_rotate_left(ctx, a, -steps, galois_key, stream);
}

// =========================================================================
// Stream Management
// =========================================================================

StreamHandle heongpu_stream_create() {
#ifdef HEONGPU_AVAILABLE
    cudaStream_t stream;
    cudaError_t err = cudaStreamCreate(&stream);
    if (err != cudaSuccess) {
        return nullptr;
    }
    return static_cast<StreamHandle>(stream);
#else
    return nullptr;
#endif
}

void heongpu_stream_destroy(StreamHandle stream) {
#ifdef HEONGPU_AVAILABLE
    if (stream) {
        cudaStreamDestroy(static_cast<cudaStream_t>(stream));
    }
#endif
}

int32_t heongpu_stream_sync(StreamHandle stream) {
#ifdef HEONGPU_AVAILABLE
    if (!stream) {
        return HEONGPU_ERROR_INVALID_CONTEXT;
    }
    cudaError_t err = cudaStreamSynchronize(static_cast<cudaStream_t>(stream));
    if (err != cudaSuccess) {
        return HEONGPU_ERROR_CUDA;
    }
    return HEONGPU_SUCCESS;
#else
    return HEONGPU_ERROR_NOT_INITIALIZED;
#endif
}

int32_t heongpu_sync_all() {
#ifdef HEONGPU_AVAILABLE
    cudaError_t err = cudaDeviceSynchronize();
    if (err != cudaSuccess) {
        return HEONGPU_ERROR_CUDA;
    }
    return HEONGPU_SUCCESS;
#else
    return HEONGPU_ERROR_NOT_INITIALIZED;
#endif
}

// =========================================================================
// Memory Management
// =========================================================================

int32_t heongpu_get_memory_usage(
    int32_t device_idx,
    uint64_t* used_bytes,
    uint64_t* total_bytes
) {
#ifdef HEONGPU_AVAILABLE
    if (!used_bytes || !total_bytes) {
        return HEONGPU_ERROR_INVALID_CIPHERTEXT;
    }

    cudaSetDevice(device_idx);

    size_t free_mem, total_mem;
    cudaError_t err = cudaMemGetInfo(&free_mem, &total_mem);
    if (err != cudaSuccess) {
        return HEONGPU_ERROR_CUDA;
    }

    *total_bytes = total_mem;
    *used_bytes = total_mem - free_mem;

    return HEONGPU_SUCCESS;
#else
    return HEONGPU_ERROR_NOT_INITIALIZED;
#endif
}

int32_t heongpu_gc() {
#ifdef HEONGPU_AVAILABLE
    // Force synchronization and cleanup
    cudaError_t err = cudaDeviceSynchronize();
    if (err != cudaSuccess) {
        return HEONGPU_ERROR_CUDA;
    }
    return HEONGPU_SUCCESS;
#else
    return HEONGPU_ERROR_NOT_INITIALIZED;
#endif
}

// =========================================================================
// Multi-GPU Support
// =========================================================================

/// Set the active CUDA device for subsequent operations
/// Returns 0 on success, negative error code on failure
int32_t heongpu_set_device(int32_t device_idx) {
#ifdef HEONGPU_AVAILABLE
    if (!g_initialized) {
        return HEONGPU_ERROR_NOT_INITIALIZED;
    }

    int device_count = 0;
    cudaError_t err = cudaGetDeviceCount(&device_count);
    if (err != cudaSuccess) {
        return HEONGPU_ERROR_CUDA;
    }

    if (device_idx < 0 || device_idx >= device_count) {
        return HEONGPU_ERROR_INVALID_CONTEXT;
    }

    err = cudaSetDevice(device_idx);
    if (err != cudaSuccess) {
        return HEONGPU_ERROR_CUDA;
    }

    return HEONGPU_SUCCESS;
#else
    return HEONGPU_ERROR_NOT_INITIALIZED;
#endif
}

/// Get the current active CUDA device
/// Returns device index on success, -1 on failure
int32_t heongpu_get_device() {
#ifdef HEONGPU_AVAILABLE
    if (!g_initialized) {
        return -1;
    }

    int device;
    cudaError_t err = cudaGetDevice(&device);
    if (err != cudaSuccess) {
        return -1;
    }
    return device;
#else
    return -1;
#endif
}

/// Create a BFV context on a specific GPU device
/// The context will be bound to the specified device for all operations
ContextHandle heongpu_context_create_on_device(
    const BfvParameters* params,
    int32_t device_idx
) {
#ifdef HEONGPU_AVAILABLE
    if (!g_initialized || !params) {
        return nullptr;
    }

    // Validate device index
    int device_count = 0;
    cudaError_t err = cudaGetDeviceCount(&device_count);
    if (err != cudaSuccess || device_idx < 0 || device_idx >= device_count) {
        return nullptr;
    }

    // Set device before context creation
    err = cudaSetDevice(device_idx);
    if (err != cudaSuccess) {
        return nullptr;
    }

    try {
        auto* ctx = new ContextInternal(params, device_idx);
        return static_cast<ContextHandle>(ctx);
    } catch (...) {
        return nullptr;
    }
#else
    return nullptr;
#endif
}

/// Get the device ID associated with a context
/// Returns device index or -1 if invalid
int32_t heongpu_context_get_device(ContextHandle ctx) {
#ifdef HEONGPU_AVAILABLE
    if (!ctx) {
        return -1;
    }
    return static_cast<ContextInternal*>(ctx)->device_id;
#else
    return -1;
#endif
}

/// Ensure operations use the context's device
/// Call this before any operation on a context to ensure correct device
int32_t heongpu_context_activate_device(ContextHandle ctx) {
#ifdef HEONGPU_AVAILABLE
    if (!ctx) {
        return HEONGPU_ERROR_INVALID_CONTEXT;
    }

    auto* context = static_cast<ContextInternal*>(ctx);
    cudaError_t err = cudaSetDevice(context->device_id);
    if (err != cudaSuccess) {
        return HEONGPU_ERROR_CUDA;
    }

    return HEONGPU_SUCCESS;
#else
    return HEONGPU_ERROR_NOT_INITIALIZED;
#endif
}

/// Copy a ciphertext from one device to another
/// Returns handle to new ciphertext on destination device, or nullptr on failure
CiphertextHandle heongpu_ciphertext_copy_to_device(
    ContextHandle src_ctx,
    CiphertextHandle src_ct,
    ContextHandle dst_ctx
) {
#ifdef HEONGPU_AVAILABLE
    if (!src_ctx || !src_ct || !dst_ctx) {
        return nullptr;
    }

    try {
        auto* src_context = static_cast<ContextInternal*>(src_ctx);
        auto* dst_context = static_cast<ContextInternal*>(dst_ctx);
        auto* ct_src = static_cast<CiphertextInternal*>(src_ct);

        // If same device, just do a regular copy
        if (src_context->device_id == dst_context->device_id) {
            cudaSetDevice(dst_context->device_id);
            auto* result = new CiphertextInternal(dst_context->context);
            result->ct = ct_src->ct;
            result->slot_count = ct_src->slot_count;
            return static_cast<CiphertextHandle>(result);
        }

        // Cross-device copy requires serialization
        // Step 1: Get size needed for serialization on source device
        cudaSetDevice(src_context->device_id);
        cudaDeviceSynchronize();  // Ensure source data is ready

        // For now, use a simple approach: copy via host memory
        // HEonGPU ciphertexts can be copied directly if we access the underlying data

        // Create result on destination device
        cudaSetDevice(dst_context->device_id);
        auto* result = new CiphertextInternal(dst_context->context);
        result->slot_count = ct_src->slot_count;

        // Copy the ciphertext data (this works because HEonGPU Ciphertext has copy assignment)
        // The assignment will handle the GPU memory allocation on the current device
        result->ct = ct_src->ct;

        cudaDeviceSynchronize();  // Ensure copy is complete

        return static_cast<CiphertextHandle>(result);
    } catch (...) {
        return nullptr;
    }
#else
    return nullptr;
#endif
}

/// Synchronize a specific device
int32_t heongpu_sync_device(int32_t device_idx) {
#ifdef HEONGPU_AVAILABLE
    cudaError_t err = cudaSetDevice(device_idx);
    if (err != cudaSuccess) {
        return HEONGPU_ERROR_CUDA;
    }

    err = cudaDeviceSynchronize();
    if (err != cudaSuccess) {
        return HEONGPU_ERROR_CUDA;
    }

    return HEONGPU_SUCCESS;
#else
    return HEONGPU_ERROR_NOT_INITIALIZED;
#endif
}

// =========================================================================
// Comparison Operations (Stubs)
//
// These return null/error to signal "not implemented in C++".
// The Rust code in comparison.rs detects null returns and falls back to
// BSGS polynomial evaluation implemented in pure Rust+HEonGPU ops.
// =========================================================================

/// Compare: result encrypts 1 if a >= b, else 0
/// Returns null to trigger Rust-side BSGS polynomial fallback.
CiphertextHandle heongpu_compare_ge(
    ContextHandle /*ctx*/,
    CiphertextHandle /*a*/,
    CiphertextHandle /*b*/,
    KeyHandle /*relin_key*/,
    int32_t /*method*/,
    StreamHandle /*stream*/
) {
    return nullptr;  // Rust fallback handles this
}

/// Batch comparison: results[i] = 1 if a[i] >= b[i], 0 otherwise
int32_t heongpu_compare_ge_batch(
    ContextHandle /*ctx*/,
    const CiphertextHandle* /*a*/,
    const CiphertextHandle* /*b*/,
    CiphertextHandle* /*results*/,
    uint64_t /*count*/,
    KeyHandle /*relin_key*/,
    int32_t /*method*/,
    const StreamHandle* /*streams*/,
    int32_t /*num_streams*/
) {
    return HEONGPU_ERROR_NOT_INITIALIZED;  // Rust fallback handles this
}

/// Compute minimum: result = min(a, b)
CiphertextHandle heongpu_min(
    ContextHandle /*ctx*/,
    CiphertextHandle /*a*/,
    CiphertextHandle /*b*/,
    KeyHandle /*relin_key*/,
    StreamHandle /*stream*/
) {
    return nullptr;  // Rust fallback handles this
}

/// Compute maximum: result = max(a, b)
CiphertextHandle heongpu_max(
    ContextHandle /*ctx*/,
    CiphertextHandle /*a*/,
    CiphertextHandle /*b*/,
    KeyHandle /*relin_key*/,
    StreamHandle /*stream*/
) {
    return nullptr;  // Rust fallback handles this
}

/// Conditional select: result = condition ? a : b
CiphertextHandle heongpu_select(
    ContextHandle /*ctx*/,
    CiphertextHandle /*condition*/,
    CiphertextHandle /*a*/,
    CiphertextHandle /*b*/,
    KeyHandle /*relin_key*/,
    StreamHandle /*stream*/
) {
    return nullptr;  // Rust fallback handles this
}

// =========================================================================
// Moduli Extraction (for cross-library prime verification)
// =========================================================================

/// Get the actual NTT coefficient modulus prime values from the context.
///
/// After context->generate(), HEonGPU selects specific NTT-friendly primes
/// for the requested bit sizes. This function extracts those exact values
/// so they can be compared with primes from other BFV libraries (e.g. fhe crate).
///
/// @param ctx        Context handle
/// @param q_primes   Output buffer for Q (computation) primes
/// @param q_count    In: buffer capacity. Out: actual Q prime count.
/// @param p_primes   Output buffer for P (key-switching) primes
/// @param p_count    In: buffer capacity. Out: actual P prime count.
/// @returns 0 on success, negative error code on failure
int32_t heongpu_context_get_moduli(
    ContextHandle ctx,
    uint64_t* q_primes,
    int32_t* q_count,
    uint64_t* p_primes,
    int32_t* p_count
) {
#ifdef HEONGPU_AVAILABLE
    if (!ctx || !q_count || !p_count) {
        return HEONGPU_ERROR_INVALID_CONTEXT;
    }

    try {
        auto* context = static_cast<ContextInternal*>(ctx);

        // get_key_modulus() returns ALL primes (Q + P) as vector<Modulus64>
        // get_ciphertext_modulus_count() returns the number of Q primes
        // get_key_modulus_count() returns the total number (Q + P)
        auto all_moduli = context->context->get_key_modulus();
        int q_size = context->context->get_ciphertext_modulus_count();
        int total_size = context->context->get_key_modulus_count();
        int p_size = total_size - q_size;

        // Check buffer sizes
        if (q_primes && *q_count < q_size) {
            *q_count = q_size;
            *p_count = p_size;
            return HEONGPU_ERROR_BUFFER_TOO_SMALL;
        }
        if (p_primes && *p_count < p_size) {
            *q_count = q_size;
            *p_count = p_size;
            return HEONGPU_ERROR_BUFFER_TOO_SMALL;
        }

        // Extract Q primes (first q_size elements)
        if (q_primes) {
            for (int i = 0; i < q_size; i++) {
                // Modulus64 has a .value field containing the actual prime
                q_primes[i] = all_moduli[i].value;
            }
        }
        *q_count = q_size;

        // Extract P primes (remaining elements)
        if (p_primes) {
            for (int i = 0; i < p_size; i++) {
                p_primes[i] = all_moduli[q_size + i].value;
            }
        }
        *p_count = p_size;

        return HEONGPU_SUCCESS;
    } catch (const std::exception& e) {
        fprintf(stderr, "[heongpu_bfv_wrapper] get_moduli failed: %s\n", e.what());
        return HEONGPU_ERROR_CUDA;
    } catch (...) {
        return HEONGPU_ERROR_CUDA;
    }
#else
    *q_count = 0;
    *p_count = 0;
    return HEONGPU_ERROR_NOT_INITIALIZED;
#endif
}

// =========================================================================
// Ciphertext Bridge: Create HEonGPU ciphertext from raw RNS coefficient arrays
// =========================================================================
//
// Used by the cross-library ciphertext bridge (fhe crate → HEonGPU).
// Takes polynomial coefficients in coefficient (PowerBasis) or NTT form
// and creates a valid HEonGPU Ciphertext<BFV> on GPU.
//
// Data layout for each polynomial:
//   [q0[0], q0[1], ..., q0[N-1],  q1[0], q1[1], ..., q1[N-1],  ...]
//   = N * num_moduli u64 values, contiguous, modulus-major

CiphertextHandle heongpu_ciphertext_from_coeff_polys(
    ContextHandle ctx,
    const uint64_t* c0_coeffs,
    const uint64_t* c1_coeffs,
    uint64_t poly_degree,
    uint64_t num_moduli,
    int32_t in_ntt_form,
    uint64_t slot_count
) {
#ifdef HEONGPU_AVAILABLE
    if (!ctx || !c0_coeffs || !c1_coeffs || poly_degree == 0 || num_moduli == 0) {
        return nullptr;
    }

    try {
        auto* context = static_cast<ContextInternal*>(ctx);
        cudaSetDevice(context->device_id);
        uint64_t poly_size = poly_degree * num_moduli;   // u64 values per polynomial
        uint64_t total_size = 2 * poly_size;              // both polynomials

        // Create a new ciphertext via the context
        auto* result = new CiphertextInternal(context->context);
        result->slot_count = static_cast<size_t>(slot_count);

        // Strategy: Serialize a dummy ciphertext to learn the format,
        // then construct our own bytes with the bridge data.
        //
        // HEonGPU's Ciphertext<BFV>::save() / load() serialize the internal
        // DeviceVector data. The data layout is:
        //   [c0_ntt_data (N*Q u64), c1_ntt_data (N*Q u64)]
        //
        // We construct a host buffer with the coefficient data, upload to GPU,
        // and if the data is in coefficient form (in_ntt_form == 0), apply
        // forward NTT using HEonGPU's internal NTT engine.
        //
        // Implementation approach: use save/load roundtrip with our data.
        // Step 1: Create a plaintext-encrypted ciphertext to get the correct
        //         internal structure (size, metadata).
        // Step 2: Overwrite the data with our bridge coefficients.
        // Step 3: Apply NTT if needed.
        //
        // NOTE: The exact implementation depends on HEonGPU's internal API
        // for setting ciphertext data directly. The approach below uses the
        // Ciphertext's data accessor if available, otherwise falls back to
        // save/load serialization format manipulation.
        //
        // TODO(GH200): Finalize this implementation after inspecting HEonGPU
        // headers on the GPU machine. The current placeholder creates a dummy
        // ciphertext and overwrites its GPU data. The NTT step may need
        // adjustment based on HEonGPU's NTT API.

        // Strategy: Encrypt zeros to properly initialize a ciphertext (correct
        // internal flags, GPU memory allocation, etc.), then overwrite the GPU
        // data with our bridge coefficients using cudaMemcpy. This bypasses the
        // save/load format entirely and directly sets the polynomial data.

        // Step 1: Create a temporary key pair and encrypt zeros to get a
        // properly-initialized ciphertext with correct dimensions
        HEKeyGenerator<Scheme::BFV> temp_keygen(context->context);
        Publickey<Scheme::BFV> temp_pk(context->context);
        Secretkey<Scheme::BFV> temp_sk(context->context);
        temp_keygen.generate_secret_key(temp_sk);
        temp_keygen.generate_public_key(temp_pk, temp_sk);

        {
            std::vector<uint64_t> zeros(poly_degree, 0);
            Plaintext<Scheme::BFV> pt(context->context);
            context->encoder->encode(pt, zeros);
            HEEncryptor<Scheme::BFV> encryptor(context->context, temp_pk);
            encryptor.encrypt(result->ct, pt);
        }

        uint64_t Q = result->ct.coeff_modulus_count();
        uint64_t N = result->ct.ring_size();
        uint64_t ct_poly_size = N * Q;

        fprintf(stderr, "[heongpu_bridge] Initialized ct: N=%lu, Q=%lu, in_ntt=%d\n",
            N, Q, result->ct.in_ntt_domain());

        // Verify dimensions match
        if (N != poly_degree || Q != num_moduli) {
            fprintf(stderr, "[heongpu_bridge] Dimension mismatch: bridge(N=%lu, Q=%lu) vs ct(N=%lu, Q=%lu)\n",
                poly_degree, num_moduli, N, Q);
            delete result;
            return nullptr;
        }

        // If bridge data is in NTT form, we need to:
        //   1. Convert dummy ct to NTT (sets in_ntt_domain_ = true)
        //   2. Upload NTT data
        //   3. Apply inverse NTT (sets in_ntt_domain_ = false, matches native encrypt)
        // If bridge data is in coefficient form, just upload directly.
        if (in_ntt_form == 1) {
            // Data from fhe crate is in NTT form.
            // We need the ciphertext in NTT state so we can apply inverse NTT after upload.
            auto& op = get_operator(context);
            op.transform_to_ntt_inplace(result->ct);
            cudaDeviceSynchronize();
            fprintf(stderr, "[heongpu_bridge] Set dummy ct to NTT state for inverse NTT, in_ntt=%d\n",
                result->ct.in_ntt_domain());
        }

        // Upload bridge data to GPU
        Data64* gpu_ptr = result->ct.data();
        if (!gpu_ptr) {
            fprintf(stderr, "[heongpu_bridge] GPU data pointer is null after initialization\n");
            delete result;
            return nullptr;
        }

        // Copy c0
        cudaError_t err = cudaMemcpy(
            gpu_ptr,
            c0_coeffs,
            ct_poly_size * sizeof(uint64_t),
            cudaMemcpyHostToDevice
        );
        if (err != cudaSuccess) {
            fprintf(stderr, "[heongpu_bridge] cudaMemcpy c0 failed: %s\n", cudaGetErrorString(err));
            delete result;
            return nullptr;
        }

        // Copy c1
        err = cudaMemcpy(
            gpu_ptr + ct_poly_size,
            c1_coeffs,
            ct_poly_size * sizeof(uint64_t),
            cudaMemcpyHostToDevice
        );
        if (err != cudaSuccess) {
            fprintf(stderr, "[heongpu_bridge] cudaMemcpy c1 failed: %s\n", cudaGetErrorString(err));
            delete result;
            return nullptr;
        }

        cudaDeviceSynchronize();
        fprintf(stderr, "[heongpu_bridge] Bridge data uploaded to GPU: 2*%lu*%lu u64 = %zu bytes\n",
            N, Q, 2 * ct_poly_size * sizeof(uint64_t));

        // Apply NTT transformation based on input form
        if (in_ntt_form == 1) {
            // Data is in NTT form, ct is in NTT state -> apply inverse NTT
            // to convert to coefficient form (matching HEonGPU's native encrypt output)
            auto& op = get_operator(context);
            op.transform_from_ntt_inplace(result->ct);
            cudaDeviceSynchronize();
            fprintf(stderr, "[heongpu_bridge] Applied inverse NTT (NTT -> coefficient form), in_ntt=%d\n",
                result->ct.in_ntt_domain());
        } else {
            // Data is already in coefficient form, ct is in coefficient state
            // No NTT needed — just leave as-is
            fprintf(stderr, "[heongpu_bridge] Data already in coefficient form, no NTT needed, in_ntt=%d\n",
                result->ct.in_ntt_domain());
        }

        return static_cast<CiphertextHandle>(result);
    } catch (const std::exception& e) {
        fprintf(stderr, "[heongpu_bridge] Failed to create ciphertext from coefficients: %s\n", e.what());
        return nullptr;
    } catch (...) {
        fprintf(stderr, "[heongpu_bridge] Unknown error creating ciphertext from coefficients\n");
        return nullptr;
    }
#else
    return nullptr;
#endif
}

// =========================================================================
// Batched Ciphertext Upload: Upload multiple ciphertexts in one shot
// =========================================================================
//
// Batches the encrypt-zeros + overwrite + NTT pattern for N ciphertexts.
// Reuses a single temp key pair across all CTs, coalesces host data into
// one large H2D transfer, then slices into individual CT buffers on GPU.
//
// Expected speedup for 100 CTs at N=16384, Q=7:
//   Individual: 100 × ~1ms = ~100ms
//   Batched:    ~10ms (H2D) + ~5ms (slice) + ~2ms (NTT) = ~17ms (~6x)

int32_t heongpu_ciphertext_batch_upload(
    ContextHandle ctx,
    const uint64_t* c0_batch,    // contiguous [ct0_c0, ct1_c0, ..., ctN_c0]
    const uint64_t* c1_batch,    // contiguous [ct0_c1, ct1_c1, ..., ctN_c1]
    uint64_t num_cts,
    uint64_t poly_degree,
    uint64_t num_moduli,
    int32_t in_ntt_form,
    uint64_t slot_count,
    CiphertextHandle* out_handles  // pre-allocated array of num_cts handles
) {
#ifdef HEONGPU_AVAILABLE
    if (!ctx || !c0_batch || !c1_batch || num_cts == 0 ||
        poly_degree == 0 || num_moduli == 0 || !out_handles) {
        return -1;
    }

    try {
        auto* context = static_cast<ContextInternal*>(ctx);

        // Activate correct device for this context
        cudaSetDevice(context->device_id);

        uint64_t poly_size = poly_degree * num_moduli;  // u64 per polynomial
        uint64_t ct_bytes = poly_size * sizeof(uint64_t);

        // Step 1: Create ONE temp key pair (shared across all CTs)
        HEKeyGenerator<Scheme::BFV> temp_keygen(context->context);
        Publickey<Scheme::BFV> temp_pk(context->context);
        Secretkey<Scheme::BFV> temp_sk(context->context);
        temp_keygen.generate_secret_key(temp_sk);
        temp_keygen.generate_public_key(temp_pk, temp_sk);
        HEEncryptor<Scheme::BFV> encryptor(context->context, temp_pk);

        // Prepare a zero plaintext (reused for all CTs)
        std::vector<uint64_t> zeros(poly_degree, 0);
        Plaintext<Scheme::BFV> pt(context->context);
        context->encoder->encode(pt, zeros);

        // Step 2: Create all ciphertexts by encrypting zeros (allocates GPU memory)
        std::vector<CiphertextInternal*> cts(num_cts);
        for (uint64_t i = 0; i < num_cts; i++) {
            cts[i] = new CiphertextInternal(context->context);
            cts[i]->slot_count = static_cast<size_t>(slot_count);
            encryptor.encrypt(cts[i]->ct, pt);
        }

        // Verify first CT dimensions
        uint64_t Q = cts[0]->ct.coeff_modulus_count();
        uint64_t N = cts[0]->ct.ring_size();
        if (N != poly_degree || Q != num_moduli) {
            fprintf(stderr, "[heongpu_batch] Dimension mismatch: bridge(N=%lu, Q=%lu) vs ct(N=%lu, Q=%lu)\n",
                poly_degree, num_moduli, N, Q);
            for (auto* ct : cts) delete ct;
            return -2;
        }

        // If NTT form, transform all CTs to NTT state first
        if (in_ntt_form == 1) {
            auto& op = get_operator(context);
            for (uint64_t i = 0; i < num_cts; i++) {
                op.transform_to_ntt_inplace(cts[i]->ct);
            }
            cudaDeviceSynchronize();
        }

        // Step 3: Allocate GPU staging buffer for coalesced upload
        uint64_t total_c0_bytes = num_cts * ct_bytes;
        Data64* gpu_staging_c0 = nullptr;
        Data64* gpu_staging_c1 = nullptr;
        cudaError_t err;

        err = cudaMalloc(&gpu_staging_c0, total_c0_bytes);
        if (err != cudaSuccess) {
            fprintf(stderr, "[heongpu_batch] cudaMalloc staging c0 failed: %s\n",
                cudaGetErrorString(err));
            for (auto* ct : cts) delete ct;
            return -3;
        }

        err = cudaMalloc(&gpu_staging_c1, total_c0_bytes);
        if (err != cudaSuccess) {
            fprintf(stderr, "[heongpu_batch] cudaMalloc staging c1 failed: %s\n",
                cudaGetErrorString(err));
            cudaFree(gpu_staging_c0);
            for (auto* ct : cts) delete ct;
            return -3;
        }

        // Step 4: Single large H2D transfers
        err = cudaMemcpy(gpu_staging_c0, c0_batch, total_c0_bytes, cudaMemcpyHostToDevice);
        if (err != cudaSuccess) {
            fprintf(stderr, "[heongpu_batch] cudaMemcpy c0 batch failed: %s\n",
                cudaGetErrorString(err));
            cudaFree(gpu_staging_c0);
            cudaFree(gpu_staging_c1);
            for (auto* ct : cts) delete ct;
            return -4;
        }

        err = cudaMemcpy(gpu_staging_c1, c1_batch, total_c0_bytes, cudaMemcpyHostToDevice);
        if (err != cudaSuccess) {
            fprintf(stderr, "[heongpu_batch] cudaMemcpy c1 batch failed: %s\n",
                cudaGetErrorString(err));
            cudaFree(gpu_staging_c0);
            cudaFree(gpu_staging_c1);
            for (auto* ct : cts) delete ct;
            return -4;
        }

        // Step 5: D2D copy from staging to individual CT buffers (very fast)
        for (uint64_t i = 0; i < num_cts; i++) {
            Data64* gpu_ptr = cts[i]->ct.data();
            uint64_t offset = i * poly_size;

            // Copy c0 for this CT
            err = cudaMemcpy(
                gpu_ptr,
                gpu_staging_c0 + offset,
                ct_bytes,
                cudaMemcpyDeviceToDevice
            );
            if (err != cudaSuccess) {
                fprintf(stderr, "[heongpu_batch] D2D copy c0[%lu] failed\n", i);
                break;
            }

            // Copy c1 for this CT
            err = cudaMemcpy(
                gpu_ptr + poly_size,
                gpu_staging_c1 + offset,
                ct_bytes,
                cudaMemcpyDeviceToDevice
            );
            if (err != cudaSuccess) {
                fprintf(stderr, "[heongpu_batch] D2D copy c1[%lu] failed\n", i);
                break;
            }
        }

        // Free staging buffers
        cudaFree(gpu_staging_c0);
        cudaFree(gpu_staging_c1);

        if (err != cudaSuccess) {
            for (auto* ct : cts) delete ct;
            return -5;
        }

        cudaDeviceSynchronize();

        // Step 6: Apply NTT transform if needed
        if (in_ntt_form == 1) {
            auto& op = get_operator(context);
            for (uint64_t i = 0; i < num_cts; i++) {
                op.transform_from_ntt_inplace(cts[i]->ct);
            }
            cudaDeviceSynchronize();
        }

        // Output handles
        for (uint64_t i = 0; i < num_cts; i++) {
            out_handles[i] = static_cast<CiphertextHandle>(cts[i]);
        }

        return 0;  // success
    } catch (const std::exception& e) {
        fprintf(stderr, "[heongpu_batch] Batch upload failed: %s\n", e.what());
        return -6;
    } catch (...) {
        fprintf(stderr, "[heongpu_batch] Unknown error in batch upload\n");
        return -6;
    }
#else
    return -1;
#endif
}

/// Create an HEonGPU secret key from a raw ternary polynomial ({-1, 0, 1}).
/// Used for cross-library key compatibility: generate key in fhe crate,
/// export polynomial, import into HEonGPU so both libraries share the same key.
///
/// @param ctx The HEonGPU context handle
/// @param sk_poly The secret key polynomial coefficients (int32, length = N)
/// @param poly_degree Length of sk_poly (must equal context's N)
/// @return Handle to the new secret key (KeyHandle), or nullptr on error
KeyHandle heongpu_secret_key_from_poly(
    ContextHandle ctx,
    const int32_t* sk_poly,
    uint64_t poly_degree
) {
#ifdef HEONGPU_AVAILABLE
    if (!ctx || !sk_poly || poly_degree == 0) return nullptr;
    try {
        auto* context = static_cast<ContextInternal*>(ctx);
        cudaSetDevice(context->device_id);

        if (poly_degree != context->poly_degree) {
            fprintf(stderr, "[heongpu_bridge] secret_key_from_poly: degree mismatch: got %lu, expected %lu\n",
                poly_degree, context->poly_degree);
            return nullptr;
        }

        // Collect stats and prepare ternary-clamped vector for constructor
        std::vector<int> poly_ternary(poly_degree);
        int min_val = 0, max_val = 0, non_ternary = 0;
        for (uint64_t i = 0; i < poly_degree; i++) {
            int v = static_cast<int>(sk_poly[i]);
            if (v < min_val) min_val = v;
            if (v > max_val) max_val = v;
            if (v < -1 || v > 1) non_ternary++;
            // Clamp to ternary for the constructor (just to get correct structure)
            poly_ternary[i] = (v < 0) ? -1 : ((v > 0) ? 1 : 0);
        }
        fprintf(stderr, "[heongpu_bridge] SK poly range: [%d, %d], non_ternary: %d/%lu\n",
            min_val, max_val, non_ternary, poly_degree);

        // Create secret key with ternary-clamped polynomial (gets correct structure + NTT tables)
        auto* key = new KeyInternal();
        key->type = KeyType::Secret;
        key->secret = std::make_unique<Secretkey<Scheme::BFV>>(poly_ternary, context->context);
        cudaDeviceSynchronize();

        // Now we need to overwrite the secret key GPU data with the CORRECT RNS reduction.
        // The constructor did:
        //   1. secretkey_rns_kernel: reduced ternary coefficients (all correct for ternary)
        //   2. GPU_NTT_Inplace: converted to NTT domain
        // We need to redo this with the actual coefficients.
        
        const int n = context->context->get_poly_modulus_degree();
        const int n_power = context->context->get_log_poly_modulus_degree();
        const int Q_prime_size = context->context->get_key_modulus_count();
        
        // Get moduli values (host-side)
        std::vector<Modulus64> moduli_host = context->context->get_key_modulus();
        
        // Do correct RNS reduction on CPU
        std::vector<uint64_t> sk_rns(Q_prime_size * n, 0);
        for (int qi = 0; qi < Q_prime_size; qi++) {
            uint64_t q_val = moduli_host[qi].value;
            for (uint64_t i = 0; i < poly_degree; i++) {
                int v = static_cast<int>(sk_poly[i]);
                uint64_t reduced;
                if (v >= 0) {
                    reduced = static_cast<uint64_t>(v);
                } else {
                    reduced = q_val - static_cast<uint64_t>(-v);
                }
                sk_rns[qi * n + i] = reduced;
            }
        }
        
        fprintf(stderr, "[heongpu_bridge] CPU RNS: sk_rns[0]=%lu (poly[0]=%d, q0=%lu)\n",
            sk_rns[0], sk_poly[0], moduli_host[0].value);
        if (non_ternary > 0) {
            // Find first non-ternary and show expected vs what kernel would give
            for (uint64_t i = 0; i < poly_degree; i++) {
                int v = static_cast<int>(sk_poly[i]);
                if (v < -1 || v > 1) {
                    uint64_t q0 = moduli_host[0].value;
                    uint64_t correct = (v >= 0) ? (uint64_t)v : (q0 - (uint64_t)(-v));
                    uint64_t buggy = (v >= 0) ? (uint64_t)v : (q0 - 1);
                    fprintf(stderr, "[heongpu_bridge] First non-ternary: poly[%lu]=%d, correct=%lu, buggy=%lu, diff=%lu\n",
                        i, v, correct, buggy, (correct > buggy) ? (correct - buggy) : (buggy - correct));
                    break;
                }
            }
        }
        
        // Upload the correctly-reduced coefficients to GPU (overwrite the NTT data)
        Data64* sk_ptr = key->secret->data();
        cudaMemcpy(sk_ptr, sk_rns.data(),
                   Q_prime_size * n * sizeof(uint64_t), cudaMemcpyHostToDevice);
        cudaDeviceSynchronize();
        
        // Apply NTT in-place (same as the constructor does)
        gpuntt::ntt_rns_configuration<Data64> cfg_ntt = {
            .n_power = n_power,
            .ntt_type = gpuntt::FORWARD,
            .ntt_layout = gpuntt::PerPolynomial,
            .reduction_poly = gpuntt::ReductionPolynomial::X_N_plus,
            .zero_padding = false,
            .stream = 0};
        
        gpuntt::GPU_NTT_Inplace(sk_ptr,
                                context->context->get_ntt_table_device()->data(),
                                context->context->get_modulus_device()->data(), cfg_ntt,
                                Q_prime_size, Q_prime_size);
        cudaDeviceSynchronize();
        
        fprintf(stderr, "[heongpu_bridge] Secret key imported with CPU-side RNS reduction (N=%lu)\n", poly_degree);

        return static_cast<KeyHandle>(key);
    } catch (const std::exception& e) {
        fprintf(stderr, "[heongpu_bridge] Failed to create secret key from poly: %s\n", e.what());
        return nullptr;
    }
#else
    return nullptr;
#endif
}

/// Download raw GPU ciphertext data to host memory for diagnostic comparison.
///
/// @param ct Ciphertext handle
/// @param out_c0 Host buffer for c0 data (N * Q u64 values), or nullptr to query sizes
/// @param out_c1 Host buffer for c1 data (N * Q u64 values), or nullptr to query sizes
/// @param out_n Output: polynomial degree N
/// @param out_q Output: number of moduli Q
/// @param out_in_ntt Output: whether data is in NTT domain (0 or 1)
/// @return 0 on success
int32_t heongpu_ciphertext_download_data(
    CiphertextHandle ct_handle,
    uint64_t* out_c0,
    uint64_t* out_c1,
    uint64_t* out_n,
    uint64_t* out_q,
    int32_t* out_in_ntt
) {
#ifdef HEONGPU_AVAILABLE
    if (!ct_handle) return HEONGPU_ERROR_INVALID_CIPHERTEXT;
    try {
        auto* ct_internal = static_cast<CiphertextInternal*>(ct_handle);
        uint64_t N = ct_internal->ct.ring_size();
        uint64_t Q = ct_internal->ct.coeff_modulus_count();
        uint64_t ct_poly_size = N * Q;

        if (out_n) *out_n = N;
        if (out_q) *out_q = Q;
        if (out_in_ntt) *out_in_ntt = ct_internal->ct.in_ntt_domain() ? 1 : 0;

        // If buffers are null, just return sizes
        if (!out_c0 && !out_c1) return HEONGPU_SUCCESS;

        Data64* gpu_ptr = ct_internal->ct.data();
        if (!gpu_ptr) {
            fprintf(stderr, "[heongpu_download] GPU data pointer is null\n");
            return HEONGPU_ERROR_INVALID_CIPHERTEXT;
        }

        if (out_c0) {
            cudaError_t err = cudaMemcpy(out_c0, gpu_ptr, ct_poly_size * sizeof(uint64_t), cudaMemcpyDeviceToHost);
            if (err != cudaSuccess) {
                fprintf(stderr, "[heongpu_download] cudaMemcpy c0 failed: %s\n", cudaGetErrorString(err));
                return HEONGPU_ERROR_CUDA;
            }
        }

        if (out_c1) {
            cudaError_t err = cudaMemcpy(out_c1, gpu_ptr + ct_poly_size, ct_poly_size * sizeof(uint64_t), cudaMemcpyDeviceToHost);
            if (err != cudaSuccess) {
                fprintf(stderr, "[heongpu_download] cudaMemcpy c1 failed: %s\n", cudaGetErrorString(err));
                return HEONGPU_ERROR_CUDA;
            }
        }

        cudaDeviceSynchronize();
        return HEONGPU_SUCCESS;
    } catch (const std::exception& e) {
        fprintf(stderr, "[heongpu_download] Error: %s\n", e.what());
        return HEONGPU_ERROR_CUDA;
    }
#else
    return HEONGPU_ERROR_NOT_INITIALIZED;
#endif
}

} // extern "C"
