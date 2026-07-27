#ifndef lobfuscator_h
#define lobfuscator_h

#include "llimits.h"
#include "lua.h"
#include "lobject.h"

#include <stdint.h>

/*
** Bytecode signature (kept for format identification, not security)
*/
#define LUA_CUSTOM_SIGNATURE "\x1b" "CHYE"

/*
** Cryptographically secure PRNG interface
** Uses /dev/urandom on Linux/macOS, BCryptGenRandom on Windows
*/
typedef struct {
    uint32_t state[8];  /* ISAAC-like state */
    uint32_t counter;
} SecureRng;

void secure_rng_init(SecureRng *rng);
uint32_t secure_rng_next(SecureRng *rng);
void secure_rng_bytes(SecureRng *rng, void *buf, size_t len);

/*
** Per-function encryption context
** Each function gets its own derived key from a master secret + function index
*/
typedef struct {
    uint32_t inst_key;      /* instruction encryption key */
    uint32_t int_key[2];    /* integer constant encryption key */
    uint8_t  hmac_key[32];  /* HMAC key for signature verification */
} FuncKey;

/* Derive per-function keys from master secret */
void derive_func_keys(const uint8_t master[32], int func_idx, FuncKey *fk);

/*
** Seed Obfuscation / De-obfuscation Accessors
** Obfuscates seeds in memory using Proto's heap address + custom masks to thwart static memory dumps.
*/
uint32_t get_inst_seed_hardened(const Proto *f);
void set_inst_seed_hardened(Proto *f, uint32_t v);
uint32_t get_vcode_seed_hardened(const Proto *f);
void set_vcode_seed_hardened(Proto *f, uint32_t v);

#define GET_INST_SEED(f)     get_inst_seed_hardened(f)
#define SET_INST_SEED(f, v)  set_inst_seed_hardened(f, v)

#define GET_VCODE_SEED(f)    get_vcode_seed_hardened(f)
#define SET_VCODE_SEED(f, v) set_vcode_seed_hardened(f, v)

/*
** Instruction encryption/decryption
** Moved to C file to prevent static analysis extraction
*/
uint32_t encrypt_instruction(uint32_t i, int idx, uint32_t seed);
uint32_t decrypt_instruction(uint32_t i, int idx, uint32_t seed);

#define ENCRYPT_INST(i, idx, seed) encrypt_instruction(i, idx, seed)
#define DECRYPT_INST(i, idx, seed) decrypt_instruction(i, idx, seed)

/*
** Integer constant encryption/decryption
** Uses dynamic key derivation from per-function seed
*/
lua_Integer encrypt_integer(lua_Integer i, uint32_t seed);
lua_Integer decrypt_integer(lua_Integer i, uint32_t seed);

#define ENCRYPT_INT(i, seed) encrypt_integer(i, seed)
#define DECRYPT_INT(i, seed) decrypt_integer(i, seed)

/*
** Float constant encryption/decryption
** Uses dynamic key derivation from per-function seed
*/
lua_Number encrypt_float(lua_Number n, uint32_t seed);
lua_Number decrypt_float(lua_Number n, uint32_t seed);

#define ENCRYPT_FLT_VAL(n, seed) encrypt_float(n, seed)
#define DECRYPT_FLT_VAL(n, seed) decrypt_float(n, seed)

/*
** Stack bounds checking macros
*/
#define CHECK_STACK_SLOT(base, idx, max) \
    do { if ((idx) < 0 || (idx) >= (max)) luaG_runerror(L, "stack index out of bounds: %d (max %d)", (idx), (max)); } while(0)

/*
** Obfuscator public API
*/
void obfuscate_proto(lua_State *L, Proto *f, int encrypt_k);
void lua_security_check(void);
void lua_start_security_thread(void);

/*
** Bytecode integrity verification
** Returns 1 if signature is valid, 0 otherwise
*/
int verify_bytecode_signature(const uint8_t *data, size_t len, const uint8_t key[32]);

#endif
