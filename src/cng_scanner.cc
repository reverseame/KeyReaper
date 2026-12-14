// CNG (BCrypt) key scanner: finds key/secret handles in a heap copy, follows them to the key objects
// and extracts symmetric keys, RSA primes, ECC private scalars and agreed secrets. Layouts: cng.h.
#include <windows.h>
#include <bcrypt.h>

#include <algorithm>
#include <cstdio>
#include <map>
#include <set>
#include <vector>

#include "cng.h"
#include "key.h"
#include "process_capturer.h"
#include "scanners.h"

#pragma comment(lib, "bcrypt.lib")

using namespace std;
using ProcessCapturer = process_manipulation::ProcessCapturer;
using HeapSegment = process_manipulation::HeapSegment;

namespace key_scanner {

namespace {

constexpr size_t kPtr = sizeof(void*);
constexpr size_t kMaxObjectRead = 0x1000;   // bytes read from a key object
constexpr size_t kBlockRead = 0x800;        // bytes read behind each followed pointer
constexpr size_t kPointerFields = 0x80;     // only the first fields of a structure are followed
constexpr size_t kMaxIntBytes = 0x400;      // largest SymCrypt integer accepted (8192-bit)

using KeySet = unordered_set<shared_ptr<Key>, Key::KeyHashFunction, Key::KeyHashFunction>;

// Reads remote memory, from the heap copy when the range lies inside it.
vector<BYTE> Read(ULONG_PTR va, size_t size, const unsigned char* heap, const HeapSegment& info,
                  ProcessCapturer& capturer) {
  if (va >= info.GetBaseAddress() && va + size <= info.GetBaseAddress() + info.GetSize()) {
    const unsigned char* p = heap + (va - info.GetBaseAddress());
    return vector<BYTE>(p, p + size);
  }
  vector<BYTE> out(size);
  SIZE_T got = 0;
  if (va < 0x10000 || capturer.GetMemoryChunk(reinterpret_cast<LPCVOID>(va), size, out.data(), &got).IsErr())
    return {};
  out.resize(got);
  return out;
}

template <typename T>
T Get(const vector<BYTE>& b, size_t off) {
  T v{};
  if (off + sizeof(T) <= b.size()) memcpy(&v, b.data() + off, sizeof(T));
  return v;
}

// SymCrypt integer: {0x67490000, nDigits, cbSize, ...} then the value in little endian.
struct SymInt {
  ULONG_PTR va;
  vector<BYTE> be;  // value, big endian, leading zeros removed
};

void CollectInts(const vector<BYTE>& block, ULONG_PTR base, map<ULONG_PTR, SymInt>& out) {
  for (size_t off = 0; off + cng::kSymCryptIntHeader <= block.size(); off += 4) {
    if (Get<DWORD>(block, off) != cng::kSymCryptIntType) continue;
    DWORD digits = Get<DWORD>(block, off + 4), cb = Get<DWORD>(block, off + 8);
    if (digits == 0 || cb <= cng::kSymCryptIntHeader || cb - cng::kSymCryptIntHeader > kMaxIntBytes) continue;
    DWORD len = cb - cng::kSymCryptIntHeader;
    if (len % digits != 0) continue;
    DWORD digit = len / digits;
    if (digit != 16 && digit != 32 && digit != 64) continue;
    if (off + cng::kSymCryptIntHeader + len > block.size()) continue;
    const BYTE* v = block.data() + off + cng::kSymCryptIntHeader;
    vector<BYTE> be(v, v + len);
    reverse(be.begin(), be.end());
    auto nz = find_if(be.begin(), be.end(), [](BYTE x) { return x != 0; });
    be.erase(be.begin(), nz);
    if (be.empty()) continue;
    out.emplace(base + off, SymInt{ base + off, move(be) });
  }
}

vector<ULONG_PTR> Pointers(const vector<BYTE>& block) {
  vector<ULONG_PTR> out;
  for (size_t off = 0; off + kPtr <= min(block.size(), kPointerFields); off += kPtr) {
    ULONG_PTR p = Get<ULONG_PTR>(block, off);
    if (p >= 0x10000 && p % kPtr == 0) out.push_back(p);
  }
  return out;
}

// SymCrypt integers stored in the object or up to two pointer hops away from it.
map<ULONG_PTR, SymInt> ReachableInts(ULONG_PTR object, const vector<BYTE>& obj, const unsigned char* heap,
                                     const HeapSegment& info, ProcessCapturer& capturer) {
  map<ULONG_PTR, SymInt> ints;
  CollectInts(obj, object, ints);
  set<ULONG_PTR> seen{ object };
  vector<ULONG_PTR> frontier = Pointers(obj);
  for (int depth = 0; depth < 2; depth++) {
    vector<ULONG_PTR> next;
    for (ULONG_PTR p : frontier) {
      if (!seen.insert(p).second) continue;
      vector<BYTE> block = Read(p, kBlockRead, heap, info, capturer);
      if (block.empty()) continue;
      CollectInts(block, p, ints);
      auto more = Pointers(block);
      next.insert(next.end(), more.begin(), more.end());
    }
    frontier = move(next);
  }
  return ints;
}

// Big-endian multiplication, enough to rebuild an RSA modulus from its primes.
vector<BYTE> Multiply(const vector<BYTE>& a, const vector<BYTE>& b) {
  // Schoolbook product on little-endian byte positions; the inner loop runs from the least significant
  // byte of b upwards so that each carry lands on the next, more significant, position.
  vector<uint32_t> r(a.size() + b.size(), 0);
  for (size_t i = 0; i < a.size(); i++) {
    const size_t ai = a.size() - 1 - i;  // weight of a[i]
    uint32_t carry = 0;
    for (size_t jw = 0; jw < b.size(); jw++) {  // jw = weight of b[b.size() - 1 - jw]
      size_t k = ai + jw;
      uint32_t t = r[k] + uint32_t(a[i]) * b[b.size() - 1 - jw] + carry;
      r[k] = t & 0xFF;
      carry = t >> 8;
    }
    for (size_t k = ai + b.size(); carry; k++) {
      uint32_t t = r[k] + carry;
      r[k] = t & 0xFF;
      carry = t >> 8;
    }
  }
  vector<BYTE> out(r.rbegin(), r.rend());
  auto nz = find_if(out.begin(), out.end(), [](BYTE x) { return x != 0; });
  out.erase(out.begin(), nz);
  return out;
}

// Checks two candidate primes by importing (e = 65537, n = p*q, p, q) into CNG and doing an
// encrypt/decrypt round trip; a wrong pair (or a wrong exponent) fails the round trip.
bool ValidRsaPrimes(const vector<BYTE>& p, const vector<BYTE>& q, vector<BYTE>& n) {
  n = Multiply(p, q);
  const BYTE e[] = { 0x01, 0x00, 0x01 };
  BCRYPT_RSAKEY_BLOB hdr{ BCRYPT_RSAPRIVATE_MAGIC, static_cast<ULONG>(n.size() * 8), sizeof(e),
                          static_cast<ULONG>(n.size()), static_cast<ULONG>(p.size()), static_cast<ULONG>(q.size()) };
  vector<BYTE> blob(reinterpret_cast<BYTE*>(&hdr), reinterpret_cast<BYTE*>(&hdr) + sizeof(hdr));
  blob.insert(blob.end(), e, e + sizeof(e));
  blob.insert(blob.end(), n.begin(), n.end());
  blob.insert(blob.end(), p.begin(), p.end());
  blob.insert(blob.end(), q.begin(), q.end());

  BCRYPT_ALG_HANDLE alg = nullptr;
  BCRYPT_KEY_HANDLE key = nullptr;
  bool ok = false;
  if (BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&alg, BCRYPT_RSA_ALGORITHM, nullptr, 0)) &&
      BCRYPT_SUCCESS(BCryptImportKeyPair(alg, nullptr, BCRYPT_RSAPRIVATE_BLOB, &key, blob.data(),
                                         static_cast<ULONG>(blob.size()), BCRYPT_NO_KEY_VALIDATION))) {
    BYTE msg[32] = "KeyReaper RSA prime check";
    vector<BYTE> ct(n.size()), back(n.size());
    ULONG got = 0;
    if (BCRYPT_SUCCESS(BCryptEncrypt(key, msg, sizeof(msg), nullptr, nullptr, 0, ct.data(),
                                     static_cast<ULONG>(ct.size()), &got, BCRYPT_PAD_PKCS1)) &&
        BCRYPT_SUCCESS(BCryptDecrypt(key, ct.data(), got, nullptr, nullptr, 0, back.data(),
                                     static_cast<ULONG>(back.size()), &got, BCRYPT_PAD_PKCS1)))
      ok = got == sizeof(msg) && memcmp(back.data(), msg, sizeof(msg)) == 0;
  }
  if (key) BCryptDestroyKey(key);
  if (alg) BCryptCloseAlgorithmProvider(alg, 0);
  SecureZeroMemory(blob.data(), blob.size());
  return ok;
}

CipherAlgorithm SymmetricAlgorithm(DWORD alg) {
  switch (alg) {
    case 1: return CipherAlgorithm::kRC4;
    case 2: return CipherAlgorithm::kAES;
    case 3: return CipherAlgorithm::kDES;
    case 4: return CipherAlgorithm::kDESX;
    case 5: return CipherAlgorithm::k3DES;
    case 6: return CipherAlgorithm::k3DES112;
    case 7: return CipherAlgorithm::kRC2;
    case 8: return CipherAlgorithm::kXTSAES;
    case 9: return CipherAlgorithm::kChaCha20Poly1305;
    default: return CipherAlgorithm::kUnknown;
  }
}

// Asymmetric algorithm numbers (low word of the object type), as in BCRYPT_*_ALGORITHM order.
CipherAlgorithm AsymmetricAlgorithm(DWORD alg) {
  if (alg == 1) return CipherAlgorithm::kRSA;
  if (alg == 2) return CipherAlgorithm::kDH;
  if (alg == 3) return CipherAlgorithm::kDSA;
  if ((alg >= 4 && alg <= 6) || alg == 11) return CipherAlgorithm::kECDSA;
  if ((alg >= 7 && alg <= 9) || alg == 10) return CipherAlgorithm::kECDH;
  return CipherAlgorithm::kUnknown;
}

// Byte length of the private scalar for the NIST curves; 0 when the curve is not encoded in the type.
size_t CurveBytes(DWORD alg) {
  switch (alg) {
    case 4: case 7: return 32;
    case 5: case 8: return 48;
    case 6: case 9: return 66;
    default: return 0;
  }
}

void ExtractSymmetric(ULONG_PTR handle, const vector<BYTE>& obj, const cng::ObjectHeader& h, KeySet& keys) {
  DWORD len = Get<DWORD>(obj, cng::kSymmetricKeyLengthOffset);
  if (len == 0 || len > cng::kSymmetricKeyMaxLength || cng::kSymmetricKeyOffset + len > obj.size()) return;
  vector<BYTE> key(obj.begin() + cng::kSymmetricKeyOffset, obj.begin() + cng::kSymmetricKeyOffset + len);
  keys.insert(make_shared<CNGKey>(SymmetricAlgorithm(h.type & 0xFFFF), key, handle, h.tag, h.type));
}

void ExtractRsa(ULONG_PTR handle, const map<ULONG_PTR, SymInt>& ints, const cng::ObjectHeader& h, KeySet& keys) {
  // Primes are the integers of equal length whose product passes the round trip.
  vector<const SymInt*> v;
  for (const auto& [va, i] : ints) v.push_back(&i);
  for (size_t a = 0; a < v.size(); a++) {
    for (size_t b = a + 1; b < v.size(); b++) {
      const auto& p = v[a]->be;
      const auto& q = v[b]->be;
      if (p.size() < 32 || p.size() != q.size()) continue;
      vector<BYTE> n;
      if (!ValidRsaPrimes(p, q, n)) continue;
      vector<BYTE> pq(p);
      pq.insert(pq.end(), q.begin(), q.end());
      keys.insert(make_shared<CNGKey>(CipherAlgorithm::kRSA, pq, handle, h.tag, h.type,
                                      map<string, vector<BYTE>>{ { "p", p }, { "q", q }, { "n", n } }));
      return;
    }
  }
  printf(" [!] CNG RSA key at 0x%p: no prime pair validated (%zu integers reachable)\n", (void*) handle, v.size());
}

void ExtractEcc(ULONG_PTR handle, const map<ULONG_PTR, SymInt>& ints, const cng::ObjectHeader& h, KeySet& keys) {
  // The private scalar is the only reachable integer no longer than the curve order; it cannot be
  // checked without the public point, so it is reported as unvalidated.
  size_t want = CurveBytes(h.type & 0xFFFF);
  for (const auto& [va, i] : ints) {
    if (want ? i.be.size() > want || i.be.size() < want - 4 : i.be.size() > 66) continue;
    vector<BYTE> d(want > i.be.size() ? want - i.be.size() : 0, 0);
    d.insert(d.end(), i.be.begin(), i.be.end());
    keys.insert(make_shared<CNGKey>(AsymmetricAlgorithm(h.type & 0xFFFF), d, handle, h.tag, h.type,
                                    map<string, vector<BYTE>>{ { "d", d } }, false));
  }
}

void ExtractSecret(ULONG_PTR handle, const vector<BYTE>& obj, const cng::ObjectHeader& h, KeySet& keys) {
  // The raw secret (little endian) ends the object; its length is the field size of the curve.
  size_t len = CurveBytes(h.type & 0xFFFF);
  if (len == 0) len = 32;
  size_t off = h.size - 2 * kPtr;
  if (h.size < 2 * kPtr || off + len > obj.size()) return;
  vector<BYTE> secret(obj.begin() + off, obj.begin() + off + len);
  reverse(secret.begin(), secret.end());
  keys.insert(make_shared<CNGKey>(CipherAlgorithm::kSecret, secret, handle, h.tag, h.type,
                                  map<string, vector<BYTE>>{}, false));
}

// Extracts the key material of one object; `handle` is the handle that points to it, or the object
// itself when it was found without a handle.
bool ExtractObject(ULONG_PTR handle, ULONG_PTR object, const unsigned char* heap, const HeapSegment& info,
                   ProcessCapturer& capturer, KeySet& keys) {
  vector<BYTE> head = Read(object, sizeof(cng::ObjectHeader), heap, info, capturer);
  if (head.size() < sizeof(cng::ObjectHeader)) return false;
  cng::ObjectHeader h = Get<cng::ObjectHeader>(head, 0);
  if (h.size < sizeof(h) || h.size > 0x100000) return false;
  DWORD interface_type = h.type >> 16;
  bool symmetric = h.tag == cng::kSymmetricKeyTag && interface_type == cng::kCipherInterface;
  bool asymmetric = (h.tag == cng::kRsaKeyTag || h.tag == cng::kEccKeyTag) && interface_type == cng::kAsymmetricInterface;
  bool secret = h.tag == cng::kSecretTag;
  if (!symmetric && !asymmetric && !secret) return false;
  // Read a little past the declared size: the 'MSEC' secret runs beyond it (see cng.h).
  vector<BYTE> obj = Read(object, min<size_t>(h.size + 0x80, kMaxObjectRead), heap, info, capturer);
  if (obj.empty()) return false;
  if (symmetric) ExtractSymmetric(handle, obj, h, keys);
  else if (h.tag == cng::kRsaKeyTag) ExtractRsa(handle, ReachableInts(object, obj, heap, info, capturer), h, keys);
  else if (h.tag == cng::kEccKeyTag) ExtractEcc(handle, ReachableInts(object, obj, heap, info, capturer), h, keys);
  else ExtractSecret(handle, obj, h, keys);
  return true;
}

}  // namespace

KeySet CNGScan::Scan(unsigned char* input_buffer, HeapSegment heap_info, ProcessCapturer& capturer) const {
  KeySet keys;
  size_t handles = 0, objects = 0;
  const size_t size = heap_info.GetSize();
  for (size_t off = 0; off + cng::kKeyHandleSize <= size; off += kPtr) {
    DWORD first = *reinterpret_cast<DWORD*>(input_buffer + off);
    DWORD tag = *reinterpret_cast<DWORD*>(input_buffer + off + 4);
    ULONG_PTR here = heap_info.GetBaseAddress() + off;
    bool is_handle = (first == cng::kKeyHandleSize && tag == cng::kKeyHandleTag) ||
                     (first == cng::kSecretHandleSize && tag == cng::kSecretHandleTag);
    if (is_handle) {
      // Handle and object may live in different heaps: follow the pointer.
      ULONG_PTR object = *reinterpret_cast<ULONG_PTR*>(input_buffer + off + cng::kHandleObjectOffset);
      handles += ExtractObject(here, object, input_buffer, heap_info, capturer, keys);
    } else if (tag == cng::kSymmetricKeyTag || tag == cng::kRsaKeyTag || tag == cng::kEccKeyTag ||
               tag == cng::kSecretTag) {
      // Objects whose handle is in a heap we did not copy (or already freed) are found by their tag.
      // Keys reached both ways are deduplicated by the key set.
      objects += ExtractObject(here, here, input_buffer, heap_info, capturer, keys);
    }
  }
  printf(" [i] CNG: %zu handles and %zu objects followed, %zu keys extracted\n", handles, objects, keys.size());
  return keys;
}

}  // namespace key_scanner
