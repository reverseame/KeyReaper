#ifndef CNG_H
#define CNG_H

#include <windows.h>

#include <string>

#include <nlohmann/json.hpp>

/*
 * In-memory layout of CNG (bcrypt.dll / bcryptprimitives.dll) key objects, as measured on
 * Windows 10 22H2 (19045) and Windows 11 24H2 (26100), x86 (WoW64) and x64.
 *
 *  key handle  {DWORD size, DWORD tag 'RUUU', PVOID hAlgorithm, PVOID object, ...}
 *  secret      {DWORD size, DWORD tag 'TUUU', PVOID hAlgorithm, PVOID object, ...}
 *  object      {DWORD size, DWORD tag 'MS??', DWORD type = interface << 16 | algorithm, ...}
 *    'MSSK' symmetric: DWORD key length at +0x38, raw key at +0x3c; chaining mode at +0x0c (0 none, 1 CBC, 2 ECB,
 *      3 CFB, 4 CCM, 5 GCM), block length at +0x10, message block length (CFB feedback, bytes) at +0x14, and at
 *      +0x28 the IV register (BCRYPT_INITIALIZATION_VECTOR of the key): the IV set on the key, or after a
 *      BCryptEncrypt/BCryptDecrypt call with pbIV the chaining value that call returned in pbIV; zero after a
 *      call with BCRYPT_BLOCK_PADDING. The IV a caller passes per call is not kept. Same offsets in x86 and x64
 *      (measured with kr-keymode, baseline/src, on Windows 10 22H2, 11 23H2 and 11 24H2)
 *    'MSRK' RSA, 'MSKY' ECC: private values live in SymCrypt integers reachable through pointers
 *    'MSRK' +0x20 (x64) / +0x18 (x86): pointer to the key data, a block that starts with the key's own modulus
 *      (the first SymCrypt integer behind the pointer, at +0x120 on x64 and +0xd0 on x86)
 *    'MSKY' +0x18 (x64) / +0x10 (x86): pointer to the SYMCRYPT_ECKEY, whose poPublicKey (SYMCRYPT_ECPOINT)
 *      and piPrivateKey (SymCrypt integer) are at +0x10/+0x18 (x64), +0x08/+0x0C (x86, SymCrypt before commit
 *      317e785: Windows 10 22H2, 11 23H2) or +0x0C/+0x10 (x86, after it: Windows 11 24H2)
 *    'MSEC' secret agreement: raw secret (little endian) ends the object, at size - 2 * sizeof(PVOID)
 *  SymCrypt integer {DWORD 0x67490000, DWORD nDigits, DWORD cbSize, ...} header of 0x20 (x64) or
 *    0x10 (x86) bytes, followed by the value in little endian (nDigits * digit size bytes).
 * Tags are stored as DWORDs, so 'MSSK' appears as the bytes "KSSM".
 */
namespace cng {

constexpr DWORD kKeyHandleTag = 0x55555552;     // "RUUU"
constexpr DWORD kSecretHandleTag = 0x55555554;  // "TUUU"
constexpr DWORD kKeyHandleSize = sizeof(void*) == 8 ? 0x20 : 0x14;
constexpr DWORD kSecretHandleSize = sizeof(void*) == 8 ? 0x18 : 0x10;
constexpr DWORD kHandleObjectOffset = 8 + sizeof(void*);

constexpr DWORD kSymmetricKeyTag = 0x4D53534B;  // 'MSSK'
constexpr DWORD kRsaKeyTag = 0x4D53524B;        // 'MSRK'
constexpr DWORD kEccKeyTag = 0x4D534B59;        // 'MSKY'
constexpr DWORD kSecretTag = 0x4D534543;        // 'MSEC'

constexpr DWORD kSymmetricKeyLengthOffset = 0x38;
constexpr DWORD kSymmetricKeyOffset = 0x3C;
constexpr DWORD kSymmetricKeyMaxLength = 64;
constexpr DWORD kSymmetricModeOffset = 0x0C;
constexpr DWORD kSymmetricBlockLengthOffset = 0x10;
constexpr DWORD kSymmetricMessageBlockOffset = 0x14;
constexpr DWORD kSymmetricChainingOffset = 0x28;
constexpr DWORD kSymmetricChainingMax = kSymmetricKeyLengthOffset - kSymmetricChainingOffset;  // 16 bytes
// Names of the chaining-mode values (BCRYPT_CHAIN_MODE_*), indexed by the value at kSymmetricModeOffset.
constexpr const char* kChainingModes[] = { "N/A", "CBC", "ECB", "CFB", "CCM", "GCM" };

constexpr DWORD kCipherInterface = 1;           // BCRYPT_CIPHER_INTERFACE
constexpr DWORD kAsymmetricInterface = 3;       // BCRYPT_ASYMMETRIC_ENCRYPTION_INTERFACE
constexpr DWORD kSecretInterface = 4;           // BCRYPT_SECRET_AGREEMENT_INTERFACE

constexpr DWORD kRsaKeyDataOffset = sizeof(void*) == 8 ? 0x20 : 0x18;

constexpr DWORD kEcKeyOffset = sizeof(void*) == 8 ? 0x18 : 0x10;
struct EcKeyLayout {
  DWORD public_key;   // poPublicKey in SYMCRYPT_ECKEY
  DWORD private_key;  // piPrivateKey
};
#ifdef _WIN64
constexpr EcKeyLayout kEcKeyLayouts[] = { { 0x10, 0x18 } };
#else
constexpr EcKeyLayout kEcKeyLayouts[] = { { 0x08, 0x0C }, { 0x0C, 0x10 } };
#endif

constexpr DWORD kSymCryptIntType = 0x67490000;
constexpr DWORD kSymCryptIntHeader = sizeof(void*) == 8 ? 0x20 : 0x10;
// SymCrypt digit: field elements (curve point coordinates) are multiples of it.
constexpr DWORD kSymCryptDigitBytes = sizeof(void*) == 8 ? 64 : 16;

// Upper-case hex of n bytes.
std::string Hex(const BYTE* bytes, size_t n);

// Chaining mode, block length, message block length and, for CBC and CFB, the IV register of an 'MSSK' object
// (`size` bytes read from its start). Empty when fewer than kSymmetricKeyLengthOffset bytes were read.
nlohmann::json SymmetricParameters(const BYTE* object, size_t size);

#pragma pack(push, 1)
struct ObjectHeader {
  DWORD size;
  DWORD tag;
  DWORD type;
};
#pragma pack(pop)

}  // namespace cng

#endif  // CNG_H
