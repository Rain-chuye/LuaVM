/*
** $Id: lundump.c,v 2.44 2015/11/02 16:09:30 roberto Exp $
** load precompiled Lua chunks
** See Copyright Notice in lua.h
*/

#define lundump_c
#define LUA_CORE

#include "lprefix.h"


#include <string.h>

#include "lua.h"

#include "lobfuscator.h"
#include "lopcodes.h"
#include "ldebug.h"
#include "ldo.h"
#include "lfunc.h"
#include "lmem.h"
#include "lobject.h"
#include "lstring.h"
#include "lundump.h"
#include "lzio.h"
#include "lsha256.h"

/* Master key for HMAC verification (must match ldump.c) */
static const uint8_t hmac_master_key[] =
    "LUA_OBFUSCATOR_HMAC_KEY_v3.5.4"
    "_SECURE_BYTECODE_SIGNATURE_";
static const size_t hmac_master_key_len = sizeof(hmac_master_key) - 1;


#if !defined(luai_verifycode)
#define luai_verifycode(L,b,f)  /* empty */
#endif


typedef struct {
    lua_State *L;
    ZIO *Z;
    const char *name;
    SHA256_CTX sha256_ctx;
    int hashing;
    unsigned int inst_seed;  /* per-function seed for string decryption */
} LoadState;


static l_noret error(LoadState *S, const char *why) {
  luaO_pushfstring(S->L, "%s: %s 预编译代码块", S->name, why);
  luaD_throw(S->L, LUA_ERRSYNTAX);
}


/*
** All high-level loads go through LoadVector; you can change it to
** adapt to the endianness of the input
*/
#define LoadVector(S,b,n)	LoadBlock(S,b,(n)*sizeof((b)[0]))

static void LoadBlock (LoadState *S, void *b, size_t size) {
  if (luaZ_read(S->Z, b, size) != 0)
    error(S, "已截断的");
  if (S->hashing) l_sha256_update(&S->sha256_ctx, (const uint8_t *)b, size);
}


#define LoadVar(S,x)		LoadVector(S,&x,1)


static lu_byte LoadByte (LoadState *S) {
  lu_byte x;
  LoadVar(S, x);
  return x;
}


static int LoadInt (LoadState *S) {
  int x;
  LoadVar(S, x);
  return x;
}


static lua_Number LoadNumber (LoadState *S) {
  lua_Number x;
  LoadVar(S, x);
  return x;
}


static lua_Integer LoadInteger (LoadState *S) {
  lua_Integer x;
  LoadVar(S, x);
  return x;
}


static TString *LoadString (LoadState *S) {
  unsigned int size = LoadByte(S);
  if (size == 0xFF)
    LoadVar(S, size);
  if (size == 0)
    return NULL;
  else if (--size <= LUAI_MAXSHORTLEN) {
    char buff[LUAI_MAXSHORTLEN];
    unsigned int j;
    unsigned int seed = S->inst_seed;
    LoadVector(S, buff, size);
    for (j = 0; j < size; j++) buff[j] ^= (lu_byte)((seed >> ((j & 3) * 8)) & 0xFF);
    return luaS_newlstr(S->L, buff, size);
  }
  else {
    TString *ts = luaS_createlngstrobj(S->L, size);
    unsigned int j;
    unsigned int seed = S->inst_seed;
    char *s;
    LoadVector(S, getstr(ts), size);
    s = (char *)getstr(ts);
    for (j = 0; j < size; j++) s[j] ^= (lu_byte)((seed >> ((j & 3) * 8)) & 0xFF);
    return ts;
  }
}


static void LoadCode (LoadState *S, Proto *f) {
  int n = LoadInt(S);
  f->code = luaM_newvector(S->L, n, Instruction);
  f->sizecode = n;
  LoadVector(S, f->code, n);
}

static void LoadVCode (LoadState *S, Proto *f) {
  int n = LoadInt(S);
  f->vcode = luaM_newvector(S->L, n, Instruction);
  f->sizevcode = n;
  LoadVector(S, f->vcode, n);
}

static void LoadOpMap (LoadState *S, Proto *f) {
  if (LoadByte(S)) {
    f->op_map = luaM_newvector(S->L, NUM_OPCODES, lu_byte);
    LoadVector(S, f->op_map, NUM_OPCODES);
  } else {
    f->op_map = NULL;
  }
}


static void LoadFunction(LoadState *S, Proto *f, TString *psource);


static void LoadConstants (LoadState *S, Proto *f) {
  int i;
  int n = LoadInt(S);
  f->k = luaM_newvector(S->L, n, TValue);
  f->sizek = n;
  for (i = 0; i < n; i++)
    setnilvalue(&f->k[i]);
  for (i = 0; i < n; i++) {
    TValue *o = &f->k[i];
    int t = LoadByte(S);
    switch (t) {
      case LUA_TNIL:
        setnilvalue(o);
            break;
      case LUA_TBOOLEAN:
      setbvalue(o, LoadByte(S));
            break;
      case LUA_TNUMFLT:
      setfltvalue(o, LoadNumber(S));
            break;
      case LUA_TNUMINT:
      setivalue(o, LoadInteger(S));
            break;
      case LUA_TSHRSTR:
      case LUA_TLNGSTR:
        setsvalue2n(S->L, o, LoadString(S));
            break;
      default:
        lua_assert(0);
    }
  }
}


static void LoadProtos (LoadState *S, Proto *f) {
  int i;
  int n = LoadInt(S);
  f->p = luaM_newvector(S->L, n, Proto *);
  f->sizep = n;
  for (i = 0; i < n; i++)
    f->p[i] = NULL;
  for (i = 0; i < n; i++) {
    f->p[i] = luaF_newproto(S->L);
    LoadFunction(S, f->p[i], f->source);
  }
}


static void LoadUpvalues (LoadState *S, Proto *f) {
  int i, n;
  n = LoadInt(S);
  f->upvalues = luaM_newvector(S->L, n, Upvaldesc);
  f->sizeupvalues = n;
  for (i = 0; i < n; i++)
    f->upvalues[i].name = NULL;
  for (i = 0; i < n; i++) {
    f->upvalues[i].instack = LoadByte(S);
    f->upvalues[i].idx = LoadByte(S);
  }
}


static void LoadDebug (LoadState *S, Proto *f) {
  int i, n;
  n = LoadInt(S);
  f->lineinfo = luaM_newvector(S->L, n, int);
  f->sizelineinfo = n;
  LoadVector(S, f->lineinfo, n);
  n = LoadInt(S);
  f->locvars = luaM_newvector(S->L, n, LocVar);
  f->sizelocvars = n;
  for (i = 0; i < n; i++)
    f->locvars[i].varname = NULL;
  for (i = 0; i < n; i++) {
    f->locvars[i].varname = LoadString(S);
    f->locvars[i].startpc = LoadInt(S);
    f->locvars[i].endpc = LoadInt(S);
  }
  n = LoadInt(S);
  for (i = 0; i < n; i++)
    f->upvalues[i].name = LoadString(S);
}


static void LoadFunction (LoadState *S, Proto *f, TString *psource) {
  f->source = LoadString(S);
  if (f->source == NULL)  /* no source in dump? */
    f->source = psource;  /* reuse parent's source */
  f->linedefined = LoadInt(S);
  f->lastlinedefined = LoadInt(S);
  f->numparams = LoadByte(S);
  f->is_vararg = LoadByte(S);
  f->maxstacksize = LoadByte(S);
  f->obfuscated = LoadByte(S);
  f->scratch_base = LoadInt(S);
  unsigned int raw_seed = LoadInt(S);
  SET_INST_SEED(f, raw_seed); printf("UNDUMP SEED of %p: raw=0x%08X deobf=0x%08X\n", (void*)f, raw_seed, GET_INST_SEED(f));
  unsigned int raw_vcode_seed = LoadInt(S);
  SET_VCODE_SEED(f, raw_vcode_seed);
  printf("UNDUMP: Proto %p: obfuscated=%d, raw_seed=0x%08X, deobf=0x%08X\n", (void*)f, f->obfuscated, raw_seed, GET_INST_SEED(f));
  S->inst_seed = GET_INST_SEED(f);  /* set seed for string decryption */
  LoadOpMap(S, f);
  LoadCode(S, f);
  LoadVCode(S, f);
  LoadConstants(S, f);
  LoadUpvalues(S, f);
  LoadProtos(S, f);
  LoadDebug(S, f);
}


static void checkliteral (LoadState *S, const char *s, const char *msg) {
  char buff[sizeof(LUA_SIGNATURE) + sizeof(LUAC_DATA)]; /* larger than both */
  size_t len = strlen(s);
  LoadVector(S, buff, len);
  if (memcmp(s, buff, len) != 0)
    error(S, msg);
}


static void fchecksize (LoadState *S, size_t size, const char *tname) {
  if (LoadByte(S) != size)
    error(S, luaO_pushfstring(S->L, "%s 大小不匹配于", tname));
}


#define checksize(S,t)	fchecksize(S,sizeof(t),#t)

static void checkHeader (LoadState *S) {
  checkliteral(S, LUA_CUSTOM_SIGNATURE + 1, "不是");  /* 1st char already checked */
  if (LoadByte(S) != LUAC_VERSION)
    error(S, "版本不匹配于");
  if (LoadByte(S) != LUAC_FORMAT)
    error(S, "格式不匹配于");
  checkliteral(S, LUAC_DATA, "损坏的");
  checksize(S, int);
  //nirenr mod
  //checksize(S, size_t);
  checksize(S, unsigned int);
  checksize(S, Instruction);
  checksize(S, lua_Integer);
  checksize(S, lua_Number);
  if (LoadInteger(S) != LUAC_INT)
    error(S, "字节序不匹配于");
  if (LoadNumber(S) != LUAC_NUM)
    error(S, "浮点格式不匹配于");
}


/*
** load precompiled chunk
*/
LClosure *luaU_undump(lua_State *L, ZIO *Z, const char *name) {
  LoadState S;
  LClosure *cl;
  if (*name == '@' || *name == '=')
    S.name = name + 1;
  else if (*name == LUA_SIGNATURE[0])
    S.name = "二进制字符串";
  else
    S.name = name;
  S.L = L;
  S.Z = Z;
  S.hashing = 1;
  l_sha256_init(&S.sha256_ctx);
  {
    uint8_t first = LUA_CUSTOM_SIGNATURE[0];
    l_sha256_update(&S.sha256_ctx, &first, 1);
  }
  checkHeader(&S);
  cl = luaF_newLclosure(L, LoadByte(&S));
  setclLvalue(L, L->top, cl);
  luaD_inctop(L);
  cl->p = luaF_newproto(L);
  LoadFunction(&S, cl->p, NULL);
  lua_assert(cl->nupvalues == cl->p->sizeupvalues);
  luai_verifycode(L, buff, cl->p);
  {
    uint8_t hash[32];
    uint8_t loaded_hmac[32];
    uint8_t expected_hmac[32];
    S.hashing = 0;
    l_sha256_final(&S.sha256_ctx, hash);

    /* Read the trailing HMAC bytes */
    if (luaZ_read(S.Z, loaded_hmac, 32) != 0) {
      error(&S, "缺少签名的");
    }

    /* Compute expected HMAC-SHA256 signature */
    l_hmac_sha256(hmac_master_key, (size_t)hmac_master_key_len,
                  hash, 32, expected_hmac);

    /* Strictly compare signatures using constant-time comparison */
    int diff = 0;
    for (int i = 0; i < 32; i++) {
      diff |= (loaded_hmac[i] ^ expected_hmac[i]);
    }
    if (diff != 0) {
      error(&S, "签名验证失败的");
    }
  }
  return cl;
}
