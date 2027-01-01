// Key blob scanner: exported key blobs (CryptoAPI and CNG) in the scanned memory. A program that exports a key
// (to wrap it, to store it, to send it) may keep the blob after it destroyed the key object, or never import it
// at all, so the blob is then the only copy of the key. Formats and checks: scanners.h (BlobScan).
#include <windows.h>

#include <algorithm>
#include <cstdio>
#include <iterator>
#include <cstring>
#include <format>
#include <map>
#include <string>
#include <vector>

#include "bignum.h"
#include "ecc_check.h"
#include "key.h"
#include "process_capturer.h"
#include "scanners.h"

using namespace std;
using ProcessCapturer = process_manipulation::ProcessCapturer;
using HeapSegment = process_manipulation::HeapSegment;

namespace key_scanner {

namespace {

constexpr DWORD kRsaPrivateMagic = 0x32415352;       // 'RSA2': RSAPUBKEY of a PRIVATEKEYBLOB, BCRYPT_RSAPRIVATE_MAGIC
constexpr DWORD kRsaFullPrivateMagic = 0x33415352;   // 'RSA3': BCRYPT_RSAFULLPRIVATE_MAGIC
constexpr DWORD kKeyDataMagic = 0x4D42444B;          // 'KDBM': BCRYPT_KEY_DATA_BLOB_MAGIC
constexpr DWORD kKeyDataVersion = 1;                 // BCRYPT_KEY_DATA_BLOB_VERSION1
constexpr DWORD kPlaintextHeader = 0x00000208;       // BLOBHEADER: bType PLAINTEXTKEYBLOB (8), bVersion 2, reserved 0
constexpr BYTE kPrivateKeyBlobType = 0x07;           // PRIVATEKEYBLOB
constexpr BYTE kBlobVersion = 0x02;                  // CUR_BLOB_VERSION
constexpr DWORD kMinRsaBits = 384, kMaxRsaBits = 16384;

DWORD Dword(const BYTE* p) {
  DWORD v;
  memcpy(&v, p, sizeof v);
  return v;
}

vector<BYTE> Strip(vector<BYTE> be) {
  auto nz = find_if(be.begin(), be.end(), [](BYTE x) { return x != 0; });
  be.erase(be.begin(), nz);
  return be;
}

vector<BYTE> BigEndian(const BYTE* p, size_t n) { return Strip(vector<BYTE>(p, p + n)); }

vector<BYTE> FromLittleEndian(const BYTE* p, size_t n) {
  return Strip(vector<BYTE>(std::reverse_iterator<const BYTE*>(p + n), std::reverse_iterator<const BYTE*>(p)));
}

size_t BitLength(const vector<BYTE>& be) {
  if (be.empty()) return 0;
  size_t bits = 8 * (be.size() - 1);
  for (BYTE top = be[0]; top; top >>= 1) bits++;
  return bits;
}

bool AllZero(const BYTE* p, size_t n) {
  for (size_t i = 0; i < n; i++)
    if (p[i]) return false;
  return true;
}

class Finder {
 public:
  Finder(const unsigned char* buffer, const HeapSegment& info, ProcessCapturer& capturer, KeySet& keys)
      : buffer_(buffer), info_(info), capturer_(capturer), keys_(keys) {}

  // `size` bytes at `va`, from the copy or, for a blob that runs past the end of the range, from the process.
  const BYTE* Fetch(ULONG_PTR va, size_t size, vector<BYTE>& copy) {
    return FetchRemote(va, size, buffer_, info_, capturer_, copy);
  }

  // CryptoAPI: RSAPUBKEY {magic 'RSA2', bitlen, pubexp}, then modulus, prime1, prime2, ... in little endian.
  // With a BLOBHEADER {PRIVATEKEYBLOB, 2, 0, CALG_RSA_KEYX or CALG_RSA_SIGN} right before it, the blob is a
  // PRIVATEKEYBLOB; without it, the bare body (the layout some programs keep after stripping the header).
  void CapiRsa(ULONG_PTR va) {
    vector<BYTE> copy;
    const BYTE* h = Fetch(va, 12, copy);
    if (!h) return;
    const DWORD bits = Dword(h + 4), e = Dword(h + 8);
    if (bits < kMinRsaBits || bits > kMaxRsaBits || bits % 8 || e < 3 || e % 2 == 0) return;
    const size_t nb = bits / 8, half = (bits + 15) / 16;
    const BYTE* b = Fetch(va, 12 + nb + 2 * half, copy);
    if (!b) return;
    const vector<BYTE> n = FromLittleEndian(b + 12, nb);
    if (BitLength(n) != bits) return;
    const vector<BYTE> p = FromLittleEndian(b + 12 + nb, half), q = FromLittleEndian(b + 12 + nb + half, half);
    if (p.size() < 2 || q.size() < 2 || Multiply(p, q) != n) return;

    vector<BYTE> head_copy;
    const BYTE* head = va >= 8 ? Fetch(va - 8, 8, head_copy) : nullptr;
    const bool header = head && head[0] == kPrivateKeyBlobType && head[1] == kBlobVersion && head[2] == 0 &&
                        head[3] == 0 && (Dword(head + 4) == CALG_RSA_KEYX || Dword(head + 4) == CALG_RSA_SIGN);
    const BYTE eb[4] = { BYTE(e >> 24), BYTE(e >> 16), BYTE(e >> 8), BYTE(e) };
    map<string, string> info{ { "bits", to_string(bits) } };
    if (header) info["alg_id"] = format("0x{:04X}", Dword(head + 4));
    Emit(CipherAlgorithm::kRSA, p, q, n, BigEndian(eb, 4), header ? "capi-PRIVATEKEYBLOB" : "capi-RSA2-body",
         header ? va - 8 : va, move(info));
  }

  // CNG: BCRYPT_RSAKEY_BLOB {magic, BitLength, cbPublicExp, cbModulus, cbPrime1, cbPrime2}, then exponent,
  // modulus, prime1, prime2 (and for RSA3 exponent1, exponent2, coefficient, private exponent), big endian.
  void CngRsa(ULONG_PTR va, DWORD magic) {
    vector<BYTE> copy;
    const BYTE* h = Fetch(va, 24, copy);
    if (!h) return;
    const DWORD bits = Dword(h + 4), cbe = Dword(h + 8), cbn = Dword(h + 12), cbp = Dword(h + 16), cbq = Dword(h + 20);
    if (bits < kMinRsaBits || bits > kMaxRsaBits || cbe < 1 || cbe > 8 || cbn != (bits + 7) / 8) return;
    if (cbp == 0 || cbq == 0 || cbp > cbn || cbq > cbn) return;
    const BYTE* b = Fetch(va, 24 + cbe + cbn + cbp + cbq, copy);
    if (!b) return;
    const BYTE* s = b + 24;
    const vector<BYTE> e = BigEndian(s, cbe), n = BigEndian(s + cbe, cbn);
    if (BitLength(n) != bits || e.empty()) return;
    const vector<BYTE> p = BigEndian(s + cbe + cbn, cbp), q = BigEndian(s + cbe + cbn + cbp, cbq);
    if (p.size() < 2 || q.size() < 2 || Multiply(p, q) != n) return;
    Emit(CipherAlgorithm::kRSA, p, q, n, e, magic == kRsaPrivateMagic ? "cng-RSAPRIVATE" : "cng-RSAFULLPRIVATE", va,
         { { "bits", to_string(bits) } });
  }

  // CNG: BCRYPT_ECCKEY_BLOB {magic, cbKey}, then X, Y, d, big endian.
  void CngEcc(ULONG_PTR va, DWORD magic) {
    struct Kind { DWORD magic; int curve; CipherAlgorithm algorithm; };  // curve -1: generic, from cbKey
    static const Kind kinds[] = {
      { 0x324B4345, int(ecc::Curve::kP256), CipherAlgorithm::kECDH },   // BCRYPT_ECDH_PRIVATE_P256_MAGIC
      { 0x344B4345, int(ecc::Curve::kP384), CipherAlgorithm::kECDH },   // BCRYPT_ECDH_PRIVATE_P384_MAGIC
      { 0x364B4345, int(ecc::Curve::kP521), CipherAlgorithm::kECDH },   // BCRYPT_ECDH_PRIVATE_P521_MAGIC
      { 0x564B4345, -1, CipherAlgorithm::kECDH },                       // BCRYPT_ECDH_PRIVATE_GENERIC_MAGIC
      { 0x32534345, int(ecc::Curve::kP256), CipherAlgorithm::kECDSA },  // BCRYPT_ECDSA_PRIVATE_P256_MAGIC
      { 0x34534345, int(ecc::Curve::kP384), CipherAlgorithm::kECDSA },  // BCRYPT_ECDSA_PRIVATE_P384_MAGIC
      { 0x36534345, int(ecc::Curve::kP521), CipherAlgorithm::kECDSA },  // BCRYPT_ECDSA_PRIVATE_P521_MAGIC
      { 0x56444345, -1, CipherAlgorithm::kECDSA },                      // BCRYPT_ECDSA_PRIVATE_GENERIC_MAGIC
    };
    const Kind* kind = nullptr;
    for (const Kind& k : kinds)
      if (k.magic == magic) kind = &k;
    if (!kind) return;
    vector<BYTE> copy;
    const BYTE* h = Fetch(va, 8, copy);
    if (!h) return;
    const DWORD cb = Dword(h + 4);
    auto curve_of = [](DWORD len) {
      return len == 32 ? ecc::Curve::kP256 : len == 48 ? ecc::Curve::kP384 : len == 66 ? ecc::Curve::kP521
                                                                                       : ecc::Curve::kX25519;
    };
    const ecc::Curve curve = kind->curve < 0 ? curve_of(cb) : ecc::Curve(kind->curve);
    if (curve == ecc::Curve::kX25519 || curve_of(cb) != curve) return;
    const BYTE* b = Fetch(va, 8 + 3 * size_t(cb), copy);
    if (!b) return;
    ecc::Confirmed c;
    if (!ecc::CheckAffine(curve, vector<uint8_t>(b + 8 + 2 * cb, b + 8 + 3 * cb), b + 8, b + 8 + cb, cb, &c)) return;
    keys_.insert(make_shared<BlobKey>(kind->algorithm, c.key, "cng-ECCPRIVATE", va, true,
                                      map<string, vector<BYTE>>{ { "d", c.key }, { "x", c.x }, { "y", c.y } },
                                      map<string, string>{ { "curve", ecc::CurveName(curve) },
                                                           { "check", "public point" } }));
  }

  // CryptoAPI: BLOBHEADER {PLAINTEXTKEYBLOB, 2, 0, aiKeyAlg}, dwKeySize, key bytes. The length must be one
  // aiKeyAlg allows.
  void CapiPlaintext(ULONG_PTR va) {
    vector<BYTE> copy;
    const BYTE* h = Fetch(va, 12, copy);
    if (!h) return;
    const DWORD alg = Dword(h + 4), len = Dword(h + 8);
    CipherAlgorithm algorithm;
    bool ok;
    switch (alg) {
      case CALG_AES_128: algorithm = CipherAlgorithm::kAES; ok = len == 16; break;
      case CALG_AES_192: algorithm = CipherAlgorithm::kAES; ok = len == 24; break;
      case CALG_AES_256: algorithm = CipherAlgorithm::kAES; ok = len == 32; break;
      case CALG_AES: algorithm = CipherAlgorithm::kAES; ok = len == 16 || len == 24 || len == 32; break;
      case CALG_DES: algorithm = CipherAlgorithm::kDES; ok = len == 8; break;
      case CALG_3DES_112: algorithm = CipherAlgorithm::k3DES; ok = len == 16; break;
      case CALG_3DES: algorithm = CipherAlgorithm::k3DES; ok = len == 24; break;
      case CALG_RC2: algorithm = CipherAlgorithm::kRC2; ok = len >= 5 && len <= 128; break;
      case CALG_RC4: algorithm = CipherAlgorithm::kRC4; ok = len >= 5 && len <= 256; break;
      default: return;
    }
    if (!ok) return;
    const BYTE* b = Fetch(va, 12 + len, copy);
    if (!b || AllZero(b + 12, len)) return;
    keys_.insert(make_shared<BlobKey>(algorithm, vector<BYTE>(b + 12, b + 12 + len), "capi-PLAINTEXTKEYBLOB", va,
                                      false, map<string, vector<BYTE>>{},
                                      map<string, string>{ { "alg_id", format("0x{:04X}", alg) } }));
  }

  // CNG: BCRYPT_KEY_DATA_BLOB_HEADER {'KDBM', version 1, cbKeyData}, key bytes. The blob does not name the
  // algorithm: 16, 24 and 32 bytes are reported as AES, 8 as DES.
  void CngKeyData(ULONG_PTR va) {
    vector<BYTE> copy;
    const BYTE* h = Fetch(va, 12, copy);
    if (!h || Dword(h + 4) != kKeyDataVersion) return;
    const DWORD len = Dword(h + 8);
    if (len != 8 && len != 16 && len != 24 && len != 32) return;
    const BYTE* b = Fetch(va, 12 + len, copy);
    if (!b || AllZero(b + 12, len)) return;
    keys_.insert(make_shared<BlobKey>(len == 8 ? CipherAlgorithm::kDES : CipherAlgorithm::kAES,
                                      vector<BYTE>(b + 12, b + 12 + len), "cng-KEY_DATA_BLOB", va, false,
                                      map<string, vector<BYTE>>{},
                                      map<string, string>{ { "algorithm_from", "key length" } }));
  }

 private:
  void Emit(CipherAlgorithm algorithm, const vector<BYTE>& p, const vector<BYTE>& q, const vector<BYTE>& n,
            const vector<BYTE>& e, const char* format_name, ULONG_PTR address, map<string, string> info) {
    vector<BYTE> pq(p);
    pq.insert(pq.end(), q.begin(), q.end());
    keys_.insert(make_shared<BlobKey>(algorithm, pq, format_name, address, true,
                                      map<string, vector<BYTE>>{ { "p", p }, { "q", q }, { "n", n }, { "e", e } },
                                      move(info)));
  }

  const unsigned char* buffer_;
  const HeapSegment& info_;
  ProcessCapturer& capturer_;
  KeySet& keys_;
};

}  // namespace

KeySet BlobScan::Scan(unsigned char* input_buffer, HeapSegment heap_info, ProcessCapturer& capturer) const {
  KeySet keys;
  Finder finder(input_buffer, heap_info, capturer, keys);
  const ULONG_PTR base = heap_info.GetBaseAddress();
  const size_t size = heap_info.GetSize();
  // Every blob field is a DWORD and the blobs start at 4-byte aligned addresses (heap blocks are 8 or 16 aligned).
  for (size_t off = (4 - base % 4) % 4; off + 4 <= size; off += 4) {
    const DWORD v = Dword(input_buffer + off);
    const ULONG_PTR va = base + off;
    switch (v) {
      case kRsaPrivateMagic:
        finder.CapiRsa(va);
        finder.CngRsa(va, v);
        break;
      case kRsaFullPrivateMagic: finder.CngRsa(va, v); break;
      case kKeyDataMagic: finder.CngKeyData(va); break;
      case kPlaintextHeader: finder.CapiPlaintext(va); break;
      default:
        if ((v & 0xFFFF) == 0x4345) finder.CngEcc(va, v);  // 'EC..'
    }
  }
  printf(" [i] Key blobs: %zu keys extracted\n", keys.size());
  return keys;
}

}  // namespace key_scanner
