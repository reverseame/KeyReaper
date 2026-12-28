#ifndef CUSTOM_CRYPTOAPI_H
#define CUSTOM_CRYPTOAPI_H

#include <windows.h>
#include <cstddef>
#include <vector>
#include <string>

namespace cryptoapi {

#if _WIN64
#define RSAENH_CONSTANT 0xE35A172CD96214A0 
#define DSSENH_CONSTANT 0xA2491D83D96214A0
#elif _WIN32 
#define RSAENH_CONSTANT 0xE35A172C
#define DSSENH_CONSTANT 0xA2491D83
#endif

enum CryptoAPIProvider {
  kRsaEnh, kDssEnh
};

const std::vector<std::string> cryptoapi_function_names = {
  "CPGenKey", "CPDeriveKey", "CPDestroyKey",
  "CPSetKeyParam", "CPGetKeyParam", "CPExportKey",
  "CPImportKey", "CPEncrypt", "CPDecrypt",
  "CPDuplicateKey"
};

/*
 * Key data of an rsaenh key (x86 | x64 offsets). Measured with kr-keymode (baseline/src) on Windows 10 22H2 and
 * Windows 11 23H2 and 24H2 against CryptGetKeyParam of the same key: KP_IV, KP_PADDING, KP_MODE, KP_MODE_BITS
 * and KP_BLOCKLEN (in bytes here) are stored as below. rsaenh does the symmetric cipher through CNG: cng_key
 * points to its own CNG key handle ('RUUU'), whose 'MSSK' object holds the chaining value of a non-final
 * CryptEncrypt/CryptDecrypt sequence (cng.h).
 */
struct RSAENH_CRYPTKEY {
  void *unknown;              // +0x00
  ALG_ID alg;                 // +0x04 | +0x08
  uint32_t flags;             // +0x08 | +0x0C
  uint32_t key_size;          // +0x0C | +0x10
  void* key_bytes;            // +0x10 | +0x18 (padding)
  void* unk_ptr1;             // alignment for 32 and 64-bit
  BYTE unk1[0x0C];
  BYTE iv[0x10];              // +0x24 | +0x34  KP_IV (block_len bytes)
  BYTE unk2[0x10];
  DWORD in_progress;          // +0x44 | +0x54  1 after a non-final CryptEncrypt/CryptDecrypt, 0 after the final one
  BYTE unk3[0x1C];
  DWORD padding;              // +0x64 | +0x74  KP_PADDING
  DWORD cipher_mode;          // +0x68 | +0x78  KP_MODE
  DWORD mode_bits;            // +0x6C | +0x7C  KP_MODE_BITS (0: not set, the provider default)
  DWORD permissions;          // +0x70 | +0x80  KP_PERMISSIONS
  DWORD effective_key_len;    // +0x74 | +0x84
  void* unk_ptr2;
  DWORD unk4;
  DWORD block_len;            // +0x80 | +0x94  KP_BLOCKLEN / 8 (0 for stream ciphers)
  DWORD unk5;                 // +0x84 | +0x98  (the fields up to here are the part every version has read)
  DWORD unk6;
  void* cng_key;              // +0x8C | +0xA0  rsaenh's CNG key handle
};
static_assert(offsetof(RSAENH_CRYPTKEY, iv) == (sizeof(void*) == 8 ? 0x34 : 0x24), "KP_IV offset");
static_assert(offsetof(RSAENH_CRYPTKEY, cipher_mode) == (sizeof(void*) == 8 ? 0x78 : 0x68), "KP_MODE offset");
static_assert(offsetof(RSAENH_CRYPTKEY, block_len) == (sizeof(void*) == 8 ? 0x94 : 0x80), "block length offset");
static_assert(offsetof(RSAENH_CRYPTKEY, cng_key) == (sizeof(void*) == 8 ? 0xA0 : 0x8C), "CNG key offset");

struct unk_struct {
  RSAENH_CRYPTKEY* key_data; //rsaenh
  void* unk2;
	uint32_t unk3;
	ALG_ID alg;  // dssenh
};

struct HCRYPTKEY {
  void* CPGenKey;
  void* CPDeriveKey;
  void* CPDestroyKey;
  void* CPSetKeyParam;
  void* CPGetKeyParam;
  void* CPExportKey;
  void* CPImportKey;
  void* CPEncrypt;
  void* CPDecrypt;
  void* CPDuplicateKey;
  HCRYPTPROV hCryptProv;
  unk_struct *magic; // XOR-ed
};

/**
 * This function performs the necessary indirections
 *  to get the pointer to the RSAENH_CRYPTKEY struct from
 *  the HCRYPTKEY struct.
 * DON'T use it on a dump, as it does not calculate
 *  the offsets.
 */
cryptoapi::RSAENH_CRYPTKEY* GetKeyStructRsaEnh(::HCRYPTKEY key);

/**
 * This function sets the exportable bit of an HCRYPTKEY
 *  to be able to export it with CryptExportKey even if
 *  it was not generated with the CRYPT_EXPORTABLE flag set.
 * Will work with any type of key, but bare in mind that 
 *  private pairs check other things too.
 * DO NOT use it on a dump, as it does not calculate
 *  the offsets.
 */
void ForceExportBitRsaEnh(::HCRYPTKEY key);

} // namespace cryptoapi

#endif // CUSTOM_CRYPTOAPI_H
