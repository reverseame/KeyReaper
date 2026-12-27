#ifndef CNG_H
#define CNG_H

#include <windows.h>

/*
 * In-memory layout of CNG (bcrypt.dll / bcryptprimitives.dll) key objects, as measured on
 * Windows 10 22H2 (19045) and Windows 11 24H2 (26100), x86 (WoW64) and x64.
 *
 *  key handle  {DWORD size, DWORD tag 'RUUU', PVOID hAlgorithm, PVOID object, ...}
 *  secret      {DWORD size, DWORD tag 'TUUU', PVOID hAlgorithm, PVOID object, ...}
 *  object      {DWORD size, DWORD tag 'MS??', DWORD type = interface << 16 | algorithm, ...}
 *    'MSSK' symmetric: DWORD key length at +0x38, raw key at +0x3c
 *    'MSRK' RSA, 'MSKY' ECC: private values live in SymCrypt integers reachable through pointers
 *    'MSRK' +0x20 (x64) / +0x18 (x86): pointer to the key data, a block that starts with the key's own modulus
 *      (the first SymCrypt integer behind the pointer, at +0x120 on x64 and +0xd0 on x86)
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

constexpr DWORD kCipherInterface = 1;           // BCRYPT_CIPHER_INTERFACE
constexpr DWORD kAsymmetricInterface = 3;       // BCRYPT_ASYMMETRIC_ENCRYPTION_INTERFACE
constexpr DWORD kSecretInterface = 4;           // BCRYPT_SECRET_AGREEMENT_INTERFACE

constexpr DWORD kRsaKeyDataOffset = sizeof(void*) == 8 ? 0x20 : 0x18;

constexpr DWORD kSymCryptIntType = 0x67490000;
constexpr DWORD kSymCryptIntHeader = sizeof(void*) == 8 ? 0x20 : 0x10;

#pragma pack(push, 1)
struct ObjectHeader {
  DWORD size;
  DWORD tag;
  DWORD type;
};
#pragma pack(pop)

}  // namespace cng

#endif  // CNG_H
