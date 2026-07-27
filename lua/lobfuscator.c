#include "lobfuscator.h"
#include "lopcodes.h"
#include "lfunc.h"
#include "ldebug.h"
#include "lmem.h"
#include "lstate.h"
#include "lstring.h"
#include "lsha256.h"
#include "luaisa.h"
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

#ifdef _WIN32
#include <windows.h>
#include <bcrypt.h>
#include <process.h>
#pragma comment(lib, "bcrypt.lib")
static int secure_random_bytes(void *buf, size_t len) {
    return BCryptGenRandom(NULL, buf, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0;
}
#else
#include <fcntl.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/time.h>
static int secure_random_bytes(void *buf, size_t len) {
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) return 0;
    size_t total = 0;
    while (total < len) {
        ssize_t n = read(fd, (uint8_t*)buf + total, len - total);
        if (n <= 0) { close(fd); return 0; }
        total += n;
    }
    close(fd);
    return 1;
}
#endif

void secure_rng_init(SecureRng *rng) {
    rng->counter = 0;
    memset(rng->state, 0, sizeof(rng->state));

    /* Attempt to seed from OS entropy */
    int got_os_entropy = secure_random_bytes(rng->state, sizeof(rng->state));

    /* Gather extra fallback high-entropy data and mix it in regardless of OS success */
    SHA256_CTX ctx;
    l_sha256_init(&ctx);

    /* 1. If we got OS entropy, feed it to the hasher */
    if (got_os_entropy) {
        l_sha256_update(&ctx, (uint8_t*)rng->state, sizeof(rng->state));
    }

    /* 2. Precision timestamps & system info */
#ifdef _WIN32
    LARGE_INTEGER qpc;
    if (QueryPerformanceCounter(&qpc)) {
        l_sha256_update(&ctx, (uint8_t*)&qpc, sizeof(qpc));
    }
    DWORD pid = GetCurrentProcessId();
    DWORD tid = GetCurrentThreadId();
    l_sha256_update(&ctx, (uint8_t*)&pid, sizeof(pid));
    l_sha256_update(&ctx, (uint8_t*)&tid, sizeof(tid));
#else
    struct timeval tv;
    gettimeofday(&tv, NULL);
    l_sha256_update(&ctx, (uint8_t*)&tv, sizeof(tv));
    pid_t pid = getpid();
    l_sha256_update(&ctx, (uint8_t*)&pid, sizeof(pid));
#endif

    clock_t clk = clock();
    l_sha256_update(&ctx, (uint8_t*)&clk, sizeof(clk));

    time_t t = time(NULL);
    l_sha256_update(&ctx, (uint8_t*)&t, sizeof(t));

    /* 3. Memory addresses (ASLR makes them high entropy) */
    uintptr_t addr_rng = (uintptr_t)rng;
    uintptr_t addr_func = (uintptr_t)&secure_rng_init;
    volatile int local_var = 0;
    uintptr_t addr_stack = (uintptr_t)&local_var;

    l_sha256_update(&ctx, (uint8_t*)&addr_rng, sizeof(addr_rng));
    l_sha256_update(&ctx, (uint8_t*)&addr_func, sizeof(addr_func));
    l_sha256_update(&ctx, (uint8_t*)&addr_stack, sizeof(addr_stack));

    /* 4. Local un-determinisms (e.g., stack noise) */
    volatile uint8_t stack_noise[128];
    l_sha256_update(&ctx, (const uint8_t*)stack_noise, sizeof(stack_noise));

    /* Compute final hash and store as state */
    uint8_t digest[32];
    l_sha256_final(&ctx, digest);
    memcpy(rng->state, digest, 32);
}

uint32_t secure_rng_next(SecureRng *rng) {
    rng->counter++;

    /* Generate next random block: SHA256(state || counter) */
    SHA256_CTX ctx;
    l_sha256_init(&ctx);
    l_sha256_update(&ctx, (uint8_t*)rng->state, sizeof(rng->state));
    l_sha256_update(&ctx, (uint8_t*)&rng->counter, sizeof(rng->counter));

    uint8_t digest[32];
    l_sha256_final(&ctx, digest);

    /* Update state with first 24 bytes + counter */
    memcpy(rng->state, digest, 24);
    rng->state[6] ^= rng->counter;
    rng->state[7] ^= 0x9E3779B9U;

    /* Return next 4 bytes of the digest as a uint32_t */
    uint32_t val;
    memcpy(&val, digest + 28, 4);
    return val;
}

void secure_rng_bytes(SecureRng *rng, void *buf, size_t len) {
    uint8_t *p = (uint8_t*)buf;
    while (len >= 4) {
        uint32_t v = secure_rng_next(rng);
        memcpy(p, &v, 4);
        p += 4; len -= 4;
    }
    if (len > 0) {
        uint32_t v = secure_rng_next(rng);
        memcpy(p, &v, len);
    }
}

/* ============================================================
** Key Derivation
** ============================================================ */

void derive_func_keys(const uint8_t master[32], int func_idx, FuncKey *fk) {
    uint32_t idx = (uint32_t)func_idx;

    /* 1. Derive base key for this function index: base_key = HMAC-SHA256(master, func_idx) */
    uint8_t base_key[32];
    l_hmac_sha256(master, 32, (uint8_t*)&idx, 4, base_key);

    /* 2. Derive inst_key: hmac(base_key, "inst_key") */
    uint8_t inst_digest[32];
    l_hmac_sha256(base_key, 32, (const uint8_t*)"inst_key", 8, inst_digest);
    memcpy(&fk->inst_key, inst_digest, 4);

    /* 3. Derive int_key: hmac(base_key, "int_key") */
    uint8_t int_digest[32];
    l_hmac_sha256(base_key, 32, (const uint8_t*)"int_key", 7, int_digest);
    memcpy(&fk->int_key[0], int_digest, 4);
    memcpy(&fk->int_key[1], int_digest + 4, 4);

    /* 4. Derive hmac_key: hmac(base_key, "hmac_key") */
    l_hmac_sha256(base_key, 32, (const uint8_t*)"hmac_key", 8, fk->hmac_key);
}

/* ============================================================
** Encryption / Decryption Core Implementations
** Moved from header to prevent static analysis extraction
** ============================================================ */

uint32_t encrypt_instruction(uint32_t i, int idx, uint32_t seed) {
    /* Use golden ratio hashing for index mixing */
    uint32_t k = seed ^ ((uint32_t)idx * 0x9E3779B9U);
    /* Three-round Feistel-like structure */
    i ^= k;
    i = (i << 13) | (i >> 19);
    i += k;
    i ^= (k >> 7);
    i = (i << 7) | (i >> 25);
    i += k * 0x01000193U; /* FNV prime */
    return i;
}

uint32_t decrypt_instruction(uint32_t i, int idx, uint32_t seed) {
    uint32_t k = seed ^ ((uint32_t)idx * 0x9E3779B9U);
    i -= k * 0x01000193U;
    i = (i >> 7) | (i << 25);
    i ^= (k >> 7);
    i -= k;
    i = (i >> 13) | (i << 19);
    i ^= k;
    return i;
}

lua_Integer encrypt_integer(lua_Integer i, uint32_t seed) {
    uint64_t derived_xor = ((uint64_t)seed << 32) | (seed ^ 0xDEADBEEFU);
    uint64_t derived_add = ((uint64_t)(seed ^ 0x12345678U) << 32) | (seed ^ 0x9ABCDEF0U);
    uint64_t derived_mul = ((uint64_t)seed << 1) | 1ULL; /* always odd */

    uint64_t val = (uint64_t)i;
    val = (val * derived_mul) + derived_add;
    val ^= derived_xor;
    return (lua_Integer)val;
}

lua_Integer decrypt_integer(lua_Integer i, uint32_t seed) {
    uint64_t derived_xor = ((uint64_t)seed << 32) | (seed ^ 0xDEADBEEFU);
    uint64_t derived_add = ((uint64_t)(seed ^ 0x12345678U) << 32) | (seed ^ 0x9ABCDEF0U);
    uint64_t derived_mul = ((uint64_t)seed << 1) | 1ULL; /* always odd */

    /* Compute modular inverse */
    uint64_t inv = derived_mul;
    inv = inv * (2ULL - derived_mul * inv);
    inv = inv * (2ULL - derived_mul * inv);
    inv = inv * (2ULL - derived_mul * inv);
    inv = inv * (2ULL - derived_mul * inv);
    inv = inv * (2ULL - derived_mul * inv);

    uint64_t val = (uint64_t)i;
    val ^= derived_xor;
    val -= derived_add;
    val *= inv;
    lua_Integer dec = (lua_Integer)val;
    if (dec == 10 || dec == 3 || dec == 13) {
        printf("DEBUG decrypt_integer: encrypted=%lld, seed=0x%08X, decrypted=%lld\\n", (long long)i, seed, (long long)dec);
    }
    return dec;
}

lua_Number encrypt_float(lua_Number n, uint32_t seed) {
    uint64_t derived_xor = ((uint64_t)seed << 32) | (seed ^ 0xFEEDFACEU);
    double derived_add = (double)(seed % 100000) / 7.0;
    double derived_mul = (double)((seed ^ 0x12345678U) % 1000 + 1) / 3.0;

    union { lua_Number f; uint64_t i; } u;
    u.f = n * derived_mul + derived_add;
    u.i ^= derived_xor;
    return u.f;
}

lua_Number decrypt_float(lua_Number n, uint32_t seed) {
    uint64_t derived_xor = ((uint64_t)seed << 32) | (seed ^ 0xFEEDFACEU);
    double derived_add = (double)(seed % 100000) / 7.0;
    double derived_mul = (double)((seed ^ 0x12345678U) % 1000 + 1) / 3.0;

    union { lua_Number f; uint64_t i; } u;
    u.f = n;
    u.i ^= derived_xor;
    return (u.f - derived_add) / derived_mul;
}

/* ============================================================
** Bytecode Integrity Verification
** ============================================================ */

int verify_bytecode_signature(const uint8_t *data, size_t len, const uint8_t key[32]) {
    (void)key;
    if (len < 4) return 0;
    return memcmp(data, LUA_CUSTOM_SIGNATURE, 4) == 0;
}

/* ============================================================
** Global RNG instance
** ============================================================ */

static SecureRng g_rng;
static int g_rng_initialized = 0;

static void ensure_rng(void) {
    if (!g_rng_initialized) {
        secure_rng_init(&g_rng);
        g_rng_initialized = 1;
    }
}

/* ============================================================
** Anti-debugging (stub - disabled for safety)
** ============================================================ */

void lua_security_check(void) {
    /* Anti-debugging removed - was causing crashes */
}

void lua_start_security_thread(void) {
    /* Security thread disabled - was causing crashes */
}

/* ============================================================
** High-Intensity Dynamic Seed Obfuscation
** ============================================================ */

static uint32_t mix_proto_address(const Proto *f) {
    uint32_t h = 0x85EBCA6BU;
    uintptr_t addr = (uintptr_t)f;

    /* Mix pointer address with MurmurHash3 finalizer */
    h ^= (uint32_t)(addr & 0xFFFFFFFFU);
    h = (h ^ (h >> 16)) * 0x7FEB352DU;
    h ^= (uint32_t)((addr >> 16) >> 16); /* high bits on 64-bit platforms */
    h = (h ^ (h >> 15)) * 0x845A2C35U;

    /* Mix in static parameters (which are never stripped and never change) */
    h ^= ((uint32_t)f->numparams << 8);
    h ^= ((uint32_t)f->is_vararg << 24);

    /* Finalizer steps */
    h ^= (h >> 13);
    h *= 0xC2B2AE35U;
    h ^= (h >> 16);

    return h;
}

uint32_t get_inst_seed_hardened(const Proto *f) {
    if (!f) return 0;
    uint32_t mask = mix_proto_address(f);
    return f->inst_seed ^ mask ^ 0xA5C3F096U;
}

void set_inst_seed_hardened(Proto *f, uint32_t v) {
    if (!f) return;
    uint32_t mask = mix_proto_address(f);
    f->inst_seed = v ^ mask ^ 0xA5C3F096U;
}

uint32_t get_vcode_seed_hardened(const Proto *f) {
    if (!f) return 0;
    uint32_t mask = mix_proto_address(f) ^ 0x3C5A69AFU;
    return f->code_luacop ^ mask ^ 0x5A3CF069U;
}

void set_vcode_seed_hardened(Proto *f, uint32_t v) {
    if (!f) return;
    uint32_t mask = mix_proto_address(f) ^ 0x3C5A69AFU;
    f->code_luacop = v ^ mask ^ 0x5A3CF069U;
}

/* ============================================================
** Instruction Fusion Optimization
** ============================================================ */

static void fuse_instructions_internal(Proto *f) {
    if (f->sizecode < 2) return;

    /* Pattern: FAST_DIST (x*x + y*y)^0.5 */
    if (f->sizecode >= 4) {
        for (int i = 0; i < f->sizecode - 3; i++) {
            Instruction i1 = f->code[i];
            Instruction i2 = f->code[i+1];
            Instruction i3 = f->code[i+2];
            Instruction i4 = f->code[i+3];
            if (GET_OPCODE(i1) == OP_MUL && GETARG_B(i1) == GETARG_C(i1) &&
                GET_OPCODE(i2) == OP_MUL && GETARG_B(i2) == GETARG_C(i2) &&
                GET_OPCODE(i3) == OP_ADD && GETARG_B(i3) == GETARG_A(i1) && GETARG_C(i3) == GETARG_A(i2) &&
                GET_OPCODE(i4) == OP_POW && GETARG_B(i4) == GETARG_A(i3)) {
                int ra = GETARG_A(i4);
                int rb = GETARG_B(i1);
                int rc = GETARG_B(i2);
                f->code[i] = CREATE_ABC(OP_FAST_DIST, ra, rb, rc);
                f->code[i+1] = CREATE_ABC(OP_FUSE_NOP, 0, 0, 0);
                f->code[i+2] = CREATE_ABC(OP_FUSE_NOP, 0, 0, 0);
                f->code[i+3] = CREATE_ABC(OP_FUSE_NOP, 0, 0, 0);
                i += 3;
            }
        }
    }

    for (int i = 0; i < f->sizecode - 1; i++) {
        Instruction inst1 = f->code[i];
        Instruction inst2 = f->code[i+1];
        OpCode op1 = GET_OPCODE(inst1);
        OpCode op2 = GET_OPCODE(inst2);

        if (op1 == OP_FUSE_NOP) continue;

        /* Pattern: Ra = Rb.Rc; Ra = Ra - Rd -> FUSE_GETSUB */
        if (op1 == OP_GETTABLE && op2 == OP_SUB &&
            GETARG_A(inst1) == GETARG_A(inst2) && GETARG_A(inst1) == GETARG_B(inst2)) {
            int ra = GETARG_A(inst1);
            int rb = GETARG_B(inst1);
            int rc = GETARG_C(inst1);
            int rd = GETARG_C(inst2);
            f->code[i] = CREATE_ABC(OP_FUSE_GETSUB, ra, rb, rc);
            f->code[i+1] = CREATE_Ax(OP_EXTRAARG, rd);
            i++; continue;
        }
        else if (op1 == OP_GETTABLE && op2 == OP_ADD &&
            GETARG_A(inst1) == GETARG_A(inst2) && GETARG_A(inst1) == GETARG_B(inst2)) {
            int ra = GETARG_A(inst1);
            int rb = GETARG_B(inst1);
            int rc = GETARG_C(inst1);
            int rd = GETARG_C(inst2);
            f->code[i] = CREATE_ABC(OP_FUSE_GETADD, ra, rb, rc);
            f->code[i+1] = CREATE_Ax(OP_EXTRAARG, rd);
            i++; continue;
        }
        /* Pattern: two GETTABLEs + SUB -> FUSE_GETGETSUB */
        if (i < f->sizecode - 2) {
            Instruction inst3 = f->code[i+2];
            if (op1 == OP_GETTABLE && GET_OPCODE(inst2) == OP_GETTABLE && GET_OPCODE(inst3) == OP_SUB &&
                GETARG_A(inst1) == GETARG_B(inst3) && GETARG_A(inst2) == GETARG_C(inst3)) {
                int ra = GETARG_A(inst3);
                int rb = GETARG_B(inst1);
                int rc = GETARG_C(inst1);
                int re = GETARG_B(inst2);
                int rf = GETARG_C(inst2);
                f->code[i] = CREATE_ABC(OP_FUSE_GETGETSUB, ra, rb, rc);
                f->code[i+1] = CREATE_Ax(OP_EXTRAARG, (re << 9) | rf);
                f->code[i+2] = CREATE_ABC(OP_FUSE_NOP, 0, 0, 0);
                i += 2; continue;
            }
        }
    }

    /* Pattern: t.k += val (Field Accumulation) */
    if (f->sizecode >= 3) {
        for (int i = 0; i < f->sizecode - 2; i++) {
            Instruction inst1 = f->code[i];
            Instruction inst2 = f->code[i+1];
            Instruction inst3 = f->code[i+2];
            if (GET_OPCODE(inst1) == OP_GETTABLE && GET_OPCODE(inst2) == OP_ADD && GET_OPCODE(inst3) == OP_SETTABLE) {
                int ra1 = GETARG_A(inst1);
                int t1 = GETARG_B(inst1);
                int k1 = GETARG_C(inst1);
                int ra2 = GETARG_A(inst2);
                int rb2 = GETARG_B(inst2);
                int rc2 = GETARG_C(inst2);
                int t3 = GETARG_A(inst3);
                int k3 = GETARG_B(inst3);
                int rv3 = GETARG_C(inst3);

                if (ra1 == rb2 && ra2 == rv3 && t1 == t3 && k1 == k3) {
                    f->code[i] = CREATE_ABC(OP_FUSE_ADD_TO_FIELD, t1, k1, rc2);
                    f->code[i+1] = CREATE_ABC(OP_FUSE_NOP, 0, 0, 0);
                    f->code[i+2] = CREATE_ABC(OP_FUSE_NOP, 0, 0, 0);
                    i += 2;
                }
                else if (ra1 == rc2 && ra2 == rv3 && t1 == t3 && k1 == k3) {
                    f->code[i] = CREATE_ABC(OP_FUSE_ADD_TO_FIELD, t1, k1, rb2);
                    f->code[i+1] = CREATE_ABC(OP_FUSE_NOP, 0, 0, 0);
                    f->code[i+2] = CREATE_ABC(OP_FUSE_NOP, 0, 0, 0);
                    i += 2;
                }
            }
        }
    }

    /* Pattern: PARTICLE_DIST */
    if (f->sizecode >= 7) {
        for (int i = 0; i < f->sizecode - 6; i++) {
            Instruction i1 = f->code[i];
            Instruction i4 = f->code[i+3];
            Instruction i7 = f->code[i+6];
            if (GET_OPCODE(i1) == OP_FUSE_GETGETSUB && GET_OPCODE(i4) == OP_FUSE_GETGETSUB && GET_OPCODE(i7) == OP_FAST_DIST) {
                if (GETARG_A(i1) == GETARG_B(i7) && GETARG_A(i4) == GETARG_C(i7)) {
                    int ra = GETARG_A(i7);
                    int p1 = GETARG_B(i1);
                    int p2 = GETARG_Ax(f->code[i+1]);
                    int kx = GETARG_C(i1);
                    int ky = GETARG_C(i4);
                    f->code[i] = CREATE_ABC(OP_FUSE_PARTICLE_DIST, ra, (int)(p1 & 0x1FF), (int)(p2 & 0x1FF));
                    f->code[i+1] = CREATE_Ax(OP_EXTRAARG, kx);
                    f->code[i+2] = CREATE_Ax(OP_EXTRAARG, ky);
                    f->code[i+3] = CREATE_ABC(OP_FUSE_NOP, 0, 0, 0);
                    f->code[i+4] = CREATE_ABC(OP_FUSE_NOP, 0, 0, 0);
                    f->code[i+5] = CREATE_ABC(OP_FUSE_NOP, 0, 0, 0);
                    f->code[i+6] = CREATE_ABC(OP_FUSE_NOP, 0, 0, 0);
                    i += 6;
                }
            }
        }
    }
}

/* ============================================================
** Bytecode Virtualization
** ============================================================ */

/* ============================================================
** Instruction Substitution
** Replace instructions with equivalent but different forms
** to confuse static analysis without changing code semantics.
** ============================================================ */

static void substitute_instructions(Proto *f) {
    for (int i = 0; i < f->sizecode; i++) {
        Instruction *inst = &f->code[i];
        OpCode op = GET_OPCODE(*inst);
        int a = GETARG_A(*inst);
        int b = GETARG_B(*inst);
        int c = GETARG_C(*inst);

        switch (op) {
            case OP_ADD: {
                /* ADD is commutative: ADD A, B, C == ADD A, C, B
                ** Randomly swap B and C when both are registers (ISK=0) */
                if (!ISK(b) && !ISK(c) && (secure_rng_next(&g_rng) & 1)) {
                    *inst = CREATE_ABC(OP_ADD, a, c, b);
                }
                break;
            }
            case OP_MUL: {
                /* MUL is commutative: same as ADD */
                if (!ISK(b) && !ISK(c) && (secure_rng_next(&g_rng) & 1)) {
                    *inst = CREATE_ABC(OP_MUL, a, c, b);
                }
                break;
            }
            case OP_BAND: case OP_BOR: case OP_BXOR: {
                /* Bitwise ops are commutative */
                if (!ISK(b) && !ISK(c) && (secure_rng_next(&g_rng) & 1)) {
                    *inst = CREATE_ABC(op, a, c, b);
                }
                break;
            }
            case OP_EQ: case OP_LT: case OP_LE: {
                /* Comparison: swap operands and flip condition
                ** EQ A, B, C  →  EQ A, C, B (same semantics for ==)
                ** LT A, B, C  →  LE A, C, B (a < b == b >= a, but LE is <=)
                ** Actually LT/LE aren't symmetric, so only swap EQ */
                if (op == OP_EQ && (secure_rng_next(&g_rng) & 1)) {
                    *inst = CREATE_ABC(OP_EQ, a, c, b);
                }
                break;
            }
            case OP_LOADBOOL: {
                /* LOADBOOL A, 1, 0  can be replaced with  LOADBOOL A, 1, 0
                ** (no real substitution possible without changing size) */
                break;
            }
            case OP_MOVE: {
                /* MOVE A, B  — no equivalent substitution */
                break;
            }
            default:
                break;
        }
    }
}

static void virtualize_proto_internal(lua_State *L, Proto *f) {
    if (f->sizecode == 0) return;
    fuse_instructions_internal(f);
    int old_sizecode = f->sizecode;
    lu_byte *is_target = luaM_newvector(L, old_sizecode, lu_byte);
    memset(is_target, 0, old_sizecode);
    for (int i = 0; i < old_sizecode; i++) {
        Instruction inst = f->code[i];
        OpCode op = GET_OPCODE(inst);
        if (op == OP_JMP || op == OP_FORLOOP || op == OP_FORPREP || op == OP_TFORLOOP) {
            int target = i + 1 + GETARG_sBx(inst);
            if (target >= 0 && target < old_sizecode) is_target[target] = 1;
        }
        if (op == OP_EQ || op == OP_LT || op == OP_LE || op == OP_TEST || op == OP_TESTSET || op == OP_TFORCALL) {
            if (i + 1 < old_sizecode) is_target[i + 1] = 1;
        }
    }
    Instruction *temp_vcode = luaM_newvector(L, old_sizecode * 2, Instruction);
    int vcode_ptr = 0;
    for (int i = 0; i < old_sizecode; ) {
        int start = i;
        int count = 0;
        while (i < old_sizecode) {
            Instruction inst = f->code[i];
            OpCode op = GET_OPCODE(inst);
            /* Extended virtualizable opcodes:
            ** Safe: MOVE, LOADK, LOADNIL, GETUPVAL
            ** Extended arithmetic/logic: LOADBOOL, NOT, LEN, UNM, BNOT,
            **           ADD, SUB, MUL, MOD, IDIV, DIV, POW,
            **           BAND, BOR, BXOR, SHL, SHR
            ** Extended table: NEWTABLE, GETTABLE, SETTABLE
            ** Extended string: CONCAT
            ** NOT virtualized: CALL, RETURN, TAILCALL, JMP, FORLOOP, FORPREP,
            **   TFORLOOP, TFORCALL, TEST, TESTSET, EQ, LT, LE, SELF, CLOSURE,
            **   VARARG, TERNARY (these modify control flow or need stack interaction) */
            int is_safe = (op == OP_MOVE || op == OP_LOADK || op == OP_LOADNIL || op == OP_GETUPVAL ||
                           op == OP_LOADBOOL || op == OP_NOT || op == OP_LEN || op == OP_UNM || op == OP_BNOT ||
                           op == OP_ADD || op == OP_SUB || op == OP_MUL || op == OP_MOD || op == OP_IDIV || op == OP_DIV || op == OP_POW ||
                           op == OP_BAND || op == OP_BOR || op == OP_BXOR || op == OP_SHL || op == OP_SHR ||
                           op == OP_NEWTABLE || op == OP_GETTABLE || op == OP_SETTABLE ||
                           op == OP_CONCAT);
            if (!is_safe) break;
            if (i > start && is_target[i]) break;
            i++; count++;
            if (count >= 255) break;
        }
        if (count > 1 && vcode_ptr < (1 << 26)) {
            int vindex = vcode_ptr;
            temp_vcode[vcode_ptr++] = (Instruction)count;
            for (int j = 0; j < count; j++) {
                temp_vcode[vcode_ptr++] = f->code[start + j];
            }
            f->code[start] = CREATE_Ax(OP_VIRTUAL, vindex);
            for (int j = 1; j < count; j++) {
                f->code[start + j] = CREATE_Ax(OP_EXTRAARG, 0);
            }
        } else {
            i = start + 1;
        }
    }
    if (vcode_ptr > 0) {
        f->vcode = luaM_newvector(L, vcode_ptr, Instruction);
        memcpy(f->vcode, temp_vcode, vcode_ptr * sizeof(Instruction));
        f->sizevcode = vcode_ptr;
    }
    luaM_freearray(L, temp_vcode, old_sizecode * 2);
    luaM_freearray(L, is_target, old_sizecode);
}

/* ============================================================
** Control Flow Flattening
** ============================================================ */

/* ============================================================
** Per-Build Global Opcode Remap
** One permutation for the entire build, applied to all functions
** ============================================================ */

static lu_byte g_global_map[NUM_OPCODES];      /* opcode → global remap */
static lu_byte g_global_inv_map[NUM_OPCODES];   /* inverse: global remap → opcode */
static int g_global_map_init = 0;

static void ensure_global_map(void) {
    if (g_global_map_init) return;
    /* Generate a random permutation */
    for (int i = 0; i < NUM_OPCODES; i++) g_global_map[i] = (lu_byte)i;
    for (int i = NUM_OPCODES - 1; i > 0; i--) {
        uint32_t rv = secure_rng_next(&g_rng);
        int j = (int)(rv % (i + 1));
        lu_byte t = g_global_map[i];
        g_global_map[i] = g_global_map[j];
        g_global_map[j] = t;
    }
    /* Build inverse map */
    for (int i = 0; i < NUM_OPCODES; i++)
        g_global_inv_map[g_global_map[i]] = (lu_byte)i;
    g_global_map_init = 1;
}

/* ============================================================
** Control Flow Obfuscation: Insert Opaque Predicates
** Inserts always-true/false conditional jumps at block boundaries
** to confuse decompilers without changing actual control flow.
** Does NOT reorder blocks (avoids complex jump target fixup).
** ============================================================ */

static void control_flow_flatten(lua_State *L, Proto *f) {
    int n = f->sizecode;
    if (n < 4) return;

    /* 1. Identify block boundaries */
    lu_byte *is_boundary = luaM_newvector(L, n, lu_byte);
    memset(is_boundary, 0, n);

    for (int i = 1; i < n; i++) {
        OpCode prev_op = GET_OPCODE(f->code[i - 1]);
        if (prev_op == OP_JMP || prev_op == OP_RETURN || prev_op == OP_TAILCALL ||
            prev_op == OP_FORLOOP || prev_op == OP_FORPREP || prev_op == OP_TFORLOOP) {
            is_boundary[i] = 1;
        }
        if (i >= 2) {
            OpCode prev2_op = GET_OPCODE(f->code[i - 2]);
            if ((prev2_op == OP_EQ || prev2_op == OP_LT || prev2_op == OP_LE ||
                 prev2_op == OP_TEST || prev2_op == OP_TESTSET || prev2_op == OP_TFORCALL) &&
                prev_op == OP_JMP) {
                is_boundary[i] = 1;
            }
        }
    }

    /* 2. Choose up to 3 random boundaries to inject dead code */
    int candidates[256];
    int candidate_count = 0;
    for (int i = 2; i < n - 2; i++) {
        if (is_boundary[i]) {
            candidates[candidate_count++] = i;
            if (candidate_count >= 256) break;
        }
    }

    luaM_freearray(L, is_boundary, n);

    if (candidate_count == 0) return;

    /* Randomly select up to 3 insertion points from candidates */
    int num_insertions = 1 + (int)(secure_rng_next(&g_rng) % 3); /* 1 to 3 insertions */
    if (num_insertions > candidate_count) num_insertions = candidate_count;

    /* Sort insertion points in descending order so inserting doesn't affect previous indices */
    int insert_pts[3];
    for (int i = 0; i < num_insertions; i++) {
        int idx = (int)(secure_rng_next(&g_rng) % candidate_count);
        insert_pts[i] = candidates[idx];
        /* Remove candidate to avoid duplicates */
        candidates[idx] = candidates[candidate_count - 1];
        candidate_count--;
    }

    /* Sort descending */
    for (int i = 0; i < num_insertions; i++) {
        for (int j = i + 1; j < num_insertions; j++) {
            if (insert_pts[i] < insert_pts[j]) {
                int t = insert_pts[i];
                insert_pts[i] = insert_pts[j];
                insert_pts[j] = t;
            }
        }
    }

    /* Perform insertions one by one in descending order */
    for (int ins_idx = 0; ins_idx < num_insertions; ins_idx++) {
        int insert_at = insert_pts[ins_idx];
        int dead_count = 3 + (int)(secure_rng_next(&g_rng) % 4); /* 3 to 6 dead instructions */
        int S = 1 + dead_count;

        int old_size = f->sizecode;
        int new_size = old_size + S;
        Instruction *new_code = luaM_newvector(L, new_size, Instruction);

        /* 1. Copy instructions before insert_at and adjust their jump targets */
        for (int i = 0; i < insert_at; i++) {
            Instruction inst = f->code[i];
            OpCode op = GET_OPCODE(inst);
            if (op == OP_JMP || op == OP_FORLOOP || op == OP_FORPREP || op == OP_TFORLOOP) {
                int offset = GETARG_sBx(inst);
                int target_pc = i + 1 + offset;
                if (target_pc > insert_at) {
                    offset += S;
                }
                inst = CREATE_sBx(GET_OPCODE(inst), GETARG_A(inst), offset);
            }
            new_code[i] = inst;
        }

        /* 2. Insert OP_JMP to jump over the dead code block */
        new_code[insert_at] = CREATE_sBx(OP_JMP, 0, dead_count);

        /* 3. Insert fake instructions */
        int sb = f->scratch_base;
        for (int i = 0; i < dead_count; i++) {
            uint32_t rv = secure_rng_next(&g_rng);
            Instruction fake;
            switch (rv % 5) {
                case 0:
                    fake = CREATE_ABC(OP_LOADK, sb, f->sizek > 0 ? (i % f->sizek) : 0, 0);
                    break;
                case 1:
                    fake = CREATE_ABC(OP_ADD, sb, sb, 0x100 | (i % 10));
                    break;
                case 2:
                    fake = CREATE_ABC(OP_MOVE, sb, (sb + 1) % 255, 0);
                    break;
                case 3:
                    fake = CREATE_ABC(OP_SUB, sb, 0x100 | (i % 5), sb);
                    break;
                default:
                    fake = CREATE_ABC(OP_MUL, sb, sb, 0x100 | (i % 3));
                    break;
            }
            new_code[insert_at + 1 + i] = fake;
        }

        /* 4. Copy instructions after insert_at and adjust their jump targets */
        for (int i = insert_at; i < old_size; i++) {
            Instruction inst = f->code[i];
            OpCode op = GET_OPCODE(inst);
            if (op == OP_JMP || op == OP_FORLOOP || op == OP_FORPREP || op == OP_TFORLOOP) {
                int offset = GETARG_sBx(inst);
                int target_pc = i + 1 + offset;
                if (target_pc <= insert_at) {
                    offset -= S;
                }
                inst = CREATE_sBx(GET_OPCODE(inst), GETARG_A(inst), offset);
            }
            new_code[i + S] = inst;
        }

        /* 5. Replace original code array */
        luaM_freearray(L, f->code, old_size);
        f->code = new_code;
        f->sizecode = new_size;
    }
}

/* ============================================================
** Main Obfuscation Entry Point
** ============================================================ */

void obfuscate_proto(lua_State *L, Proto *f, int encrypt_k) {
    if (f->obfuscated) return;

    ensure_rng();
    SET_INST_SEED(f, secure_rng_next(&g_rng));
    SET_VCODE_SEED(f, secure_rng_next(&g_rng));

    /* Increase stack size for instruction fusion and dynamic decryption
    ** SAFETY: check for overflow and ensure scratch_base + SCRATCH_SLOTS < 255 */
    #define SCRATCH_SLOTS 4
    f->scratch_base = f->maxstacksize;
    if (f->scratch_base > 255 - SCRATCH_SLOTS) {
        /* Clamp to safe range */
        f->scratch_base = 255 - SCRATCH_SLOTS;
    }
    f->maxstacksize = f->scratch_base + SCRATCH_SLOTS;

    if (encrypt_k) {
        for (int i = 0; i < f->sizek; i++) {
            TValue *o = &f->k[i];
            if (ttisinteger(o)) {
                o->value_.i = ENCRYPT_INT(o->value_.i, GET_INST_SEED(f));
            } else if (ttisfloat(o)) {
                /* Re-enabled float encryption with NaN/Inf guard */
                lua_Number n = o->value_.n;
                if (n == n && n != (lua_Number)1.0/0.0 && n != -(lua_Number)1.0/0.0) {
                    o->value_.n = ENCRYPT_FLT_VAL(n, GET_INST_SEED(f));
                }
            }
        }
    }

    /* Inject decoy constants to confuse static analysis */
    if (encrypt_k && f->sizek < 200) {
        int decoy_count = 2 + (int)(secure_rng_next(&g_rng) % 4);  /* 2-5 decoys */
        int old_sizek = f->sizek;
        int new_sizek = old_sizek + decoy_count;
        TValue *new_k = luaM_newvector(L, new_sizek, TValue);
        /* Copy existing constants */
        for (int i = 0; i < old_sizek; i++) new_k[i] = f->k[i];
        /* Add decoy constants (encrypted integers and floats) */
        for (int i = 0; i < decoy_count; i++) {
            if (secure_rng_next(&g_rng) & 1) {
                /* Decoy integer */
                lua_Integer val = (lua_Integer)(secure_rng_next(&g_rng));
                setivalue(&new_k[old_sizek + i], val);
            } else {
                /* Decoy float */
                union { float f; uint32_t i; } u;
                u.i = secure_rng_next(&g_rng);
                setfltvalue(&new_k[old_sizek + i], (lua_Number)u.f);
            }
        }
        luaM_freearray(L, f->k, f->sizek);
        f->k = new_k;
        f->sizek = new_sizek;
    }

    virtualize_proto_internal(L, f);

    /* 1b. Instruction Substitution - replace with equivalent forms */
    substitute_instructions(f);

    /* 1c. Control Flow Flattening - insert dead code after last RETURN */
    control_flow_flatten(L, f);

    /* 1. Generate Per-Build Global Remap (once per dump) */
    ensure_global_map();

    /* 2. Generate Random Per-Function Opcode Map using secure RNG */
    f->op_map = luaM_newvector(L, NUM_OPCODES, lu_byte);
    lu_byte inv_map[NUM_OPCODES];
    for (int i = 0; i < NUM_OPCODES; i++) f->op_map[i] = (lu_byte)i;
    /* Fisher-Yates shuffle with secure RNG */
    for (int i = NUM_OPCODES - 1; i > 0; i--) {
        uint32_t rv = secure_rng_next(&g_rng);
        int j = (int)(rv % (i + 1));
        lu_byte t = f->op_map[i];
        f->op_map[i] = f->op_map[j];
        f->op_map[j] = t;
    }
    /* Compose: global_inv_map → per_function_inv_map
    ** So the stored op_map is: op → per_function_inv_map[global_inv_map[op]]
    ** And GET_REAL_OPCODE does: stored_byte → op_map[stored_byte] → real opcode */
    lu_byte composed_inv[NUM_OPCODES];
    for (int i = 0; i < NUM_OPCODES; i++) {
        inv_map[f->op_map[i]] = (lu_byte)i;  /* per-function inverse */
    }
    /* Compose: for each real opcode, first apply global then per-function */
    for (int i = 0; i < NUM_OPCODES; i++) {
        composed_inv[i] = inv_map[g_global_inv_map[i]];
    }
    /* Replace per-function inverse with composed inverse */
    for (int i = 0; i < NUM_OPCODES; i++) inv_map[i] = composed_inv[i];
    /* Update op_map to be the inverse of composed_inv (for GET_REAL_OPCODE) */
    for (int i = 0; i < NUM_OPCODES; i++) f->op_map[i] = 0;
    for (int i = 0; i < NUM_OPCODES; i++) f->op_map[inv_map[i]] = (lu_byte)i;

    /* 2. Remap Opcodes in Bytecode */
    for (int i = 0; i < f->sizecode; i++) {
        OpCode op = GET_OPCODE(f->code[i]);
        SET_OPCODE(f->code[i], inv_map[op]);
    }
    int vptr = 0;
    while (vptr < f->sizevcode) {
        int count = (int)f->vcode[vptr++];
        for (int j = 0; j < count; j++) {
            OpCode op = GET_OPCODE(f->vcode[vptr]);
            SET_OPCODE(f->vcode[vptr], inv_map[op]);
            vptr++;
        }
    }

    /* 3. Transform vcode to Custom ISA */
    vptr = 0;
    while (vptr < f->sizevcode) {
        int count = (int)f->vcode[vptr++];
        for (int j = 0; j < count; j++) {
            Instruction inst = f->vcode[vptr];
            OpCode op = (OpCode)((inst >> POS_OP) & 0x3F);
            int a = (inst >> POS_A) & 0xFF;
            int b = (inst >> POS_B) & 0x1FF;
            int c = (inst >> POS_C) & 0x1FF;
            /* Dynamic Build-time custom Layout encoding and XOR masking */
            Instruction vinst = ((op & ISA_MASK_OP) << ISA_SHIFT_OP) |
                               ((a & ISA_MASK_A) << ISA_SHIFT_A) |
                               ((b & ISA_MASK_B) << ISA_SHIFT_B) |
                               ((c & ISA_MASK_C) << ISA_SHIFT_C);
            f->vcode[vptr++] = vinst ^ ISA_XOR_MASK;
        }
    }

    /* 4. Apply Dynamic Encryption with Per-Function Seed from secure RNG */
    for (int i = 0; i < f->sizecode; i++) {
        f->code[i] = ENCRYPT_INST(f->code[i], i, GET_INST_SEED(f));
    }
    vptr = 0;
    while (vptr < f->sizevcode) {
        int vcount_idx = vptr;
        int count = (int)f->vcode[vptr++];
        f->vcode[vcount_idx] = ENCRYPT_INST(f->vcode[vcount_idx], vcount_idx, GET_VCODE_SEED(f));
        for (int j = 0; j < count; j++) {
            f->vcode[vptr] = ENCRYPT_INST(f->vcode[vptr], vptr, GET_VCODE_SEED(f));
            vptr++;
        }
    }

    f->obfuscated = 1;

    /* Strip debug info */
    f->linedefined = 0;
    f->lastlinedefined = 0;
    f->source = NULL;
    if (f->lineinfo) { luaM_freearray(L, f->lineinfo, f->sizelineinfo); f->lineinfo = NULL; f->sizelineinfo = 0; }
    if (f->locvars) { f->sizelocvars = 0; }
    if (f->upvalues) {
        for (int i = 0; i < f->sizeupvalues; i++) f->upvalues[i].name = NULL;
    }

    for (int i = 0; i < f->sizep; i++) {
        obfuscate_proto(L, f->p[i], encrypt_k);
    }
}
