// CNG (BCrypt) key scanner: finds key/secret handles in a heap copy, follows them to the key objects
// and extracts symmetric keys, RSA primes, ECC private scalars and agreed secrets. Layouts: cng.h.
#include <windows.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <format>
#include <iterator>
#include <map>
#include <set>
#include <vector>

#include "cng.h"
#include "ecc_check.h"
#include "key.h"
#include "process_capturer.h"
#include "scanners.h"

using namespace std;
using ProcessCapturer = process_manipulation::ProcessCapturer;
using HeapSegment = process_manipulation::HeapSegment;

namespace cng {

string Hex(const BYTE* bytes, size_t n) {
  string s;
  s.reserve(2 * n);
  for (size_t i = 0; i < n; i++) s.append(format("{:02X}", bytes[i]));
  return s;
}

nlohmann::json SymmetricParameters(const BYTE* object, size_t size) {
  nlohmann::json p;
  if (size < kSymmetricKeyLengthOffset) return p;
  DWORD mode, block, message;
  memcpy(&mode, object + kSymmetricModeOffset, sizeof mode);
  memcpy(&block, object + kSymmetricBlockLengthOffset, sizeof block);
  memcpy(&message, object + kSymmetricMessageBlockOffset, sizeof message);
  p["mode"] = mode < std::size(kChainingModes) ? kChainingModes[mode] : "unknown";
  p["mode_value"] = mode;
  p["block_length"] = block;
  p["message_block_length"] = message;
  // CBC and CFB carry state from call to call; ECB, CCM and GCM keep none in the object (the nonce of CCM and
  // GCM is passed per call).
  if ((mode == 1 || mode == 3) && block > 0 && block <= kSymmetricChainingMax)
    p["chaining_value"] = Hex(object + kSymmetricChainingOffset, block);
  return p;
}

}  // namespace cng

namespace key_scanner {

namespace {

constexpr size_t kPtr = sizeof(void*);
constexpr size_t kMaxObjectRead = 0x1000;   // bytes read from a key object
constexpr size_t kBlockRead = 0x800;        // bytes read behind each followed pointer
constexpr size_t kPointerFields = 0x80;     // only the first fields of a structure are followed
constexpr size_t kMaxIntBytes = 0x400;      // largest SymCrypt integer accepted (8192-bit)

// Reads remote memory, from the heap copy when the range lies inside it.
vector<BYTE> Read(ULONG_PTR va, size_t size, const unsigned char* heap, const HeapSegment& info,
                  ProcessCapturer& capturer) {
  // Written without va + size: followed "pointers" are arbitrary data, and near the top of the address
  // space (0xFFFFFxxx in a 32-bit target) the sum wraps around and passed the check, reading past the copy.
  if (va >= info.GetBaseAddress() && size <= info.GetSize() && va - info.GetBaseAddress() <= info.GetSize() - size) {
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
  auto record = make_shared<CNGKey>(SymmetricAlgorithm(h.type & 0xFFFF), key, handle, h.tag, h.type);
  record->SetCipherParameters(cng::SymmetricParameters(obj.data(), obj.size()));
  keys.insert(record);
}

// The object's own modulus: the first SymCrypt integer of the block behind its key-data pointer. Empty when
// the pointer or the block cannot be read or holds no integer.
vector<BYTE> OwnModulus(const vector<BYTE>& obj, const unsigned char* heap, const HeapSegment& info,
                        ProcessCapturer& capturer) {
  ULONG_PTR key_data = Get<ULONG_PTR>(obj, cng::kRsaKeyDataOffset);
  if (key_data < 0x10000) return {};
  vector<BYTE> block = Read(key_data, kBlockRead, heap, info, capturer);
  map<ULONG_PTR, SymInt> ints;
  CollectInts(block, key_data, ints);
  if (ints.empty()) return {};
  return ints.begin()->second.be;
}

void ExtractRsa(ULONG_PTR handle, const vector<BYTE>& obj, const map<ULONG_PTR, SymInt>& ints,
                const cng::ObjectHeader& h, const unsigned char* heap, const HeapSegment& info,
                ProcessCapturer& capturer, KeySet& keys) {
  // The primes are the two reachable integers of equal length whose product is the object's own modulus.
  // The walk over the reachable integers also reaches the integers of other keys (it reads past the object
  // and 0x800 bytes behind every pointer), so a pair is accepted only for the modulus of this object: earlier
  // versions accepted any pair whose product was some reachable integer, and returned another key's pair
  // when that key's integers lay at lower addresses. This is pure arithmetic: an earlier check (import the
  // pair into CNG and do a round trip) coincided with intermittent crashes of the scanner on Win10 x64.
  vector<BYTE> n = OwnModulus(obj, heap, info, capturer);
  if (n.empty()) {
    printf(" [!] CNG RSA key at 0x%p: no modulus behind the key-data pointer (%zu integers reachable)\n",
           (void*) handle, ints.size());
    return;
  }
  vector<const SymInt*> v;
  for (const auto& [va, i] : ints) v.push_back(&i);
  for (size_t a = 0; a < v.size(); a++) {
    for (size_t b = a + 1; b < v.size(); b++) {
      const auto& p = v[a]->be;
      const auto& q = v[b]->be;
      // A product of two k-byte integers has 2k - 1 or 2k bytes.
      if (p.size() < 32 || p.size() != q.size() || (2 * p.size() != n.size() && 2 * p.size() - 1 != n.size()))
        continue;
      if (Multiply(p, q) != n) continue;
      vector<BYTE> pq(p);
      pq.insert(pq.end(), q.begin(), q.end());
      keys.insert(make_shared<CNGKey>(CipherAlgorithm::kRSA, pq, handle, h.tag, h.type,
                                      map<string, vector<BYTE>>{ { "p", p }, { "q", q }, { "n", n } }));
      return;
    }
  }
  printf(" [!] CNG RSA key at 0x%p: no prime pair validated (%zu integers reachable)\n", (void*) handle, v.size());
}

// Curves an MSKY object of this algorithm can hold, the likeliest first. None for DH and DSA.
vector<ecc::Curve> CurvesOf(DWORD alg) {
  using ecc::Curve;
  switch (alg) {
    case 4: case 7: return { Curve::kP256 };
    case 5: case 8: return { Curve::kP384 };
    case 6: case 9: return { Curve::kP521 };
    case 10: case 11: return { Curve::kX25519, Curve::kP256, Curve::kP384, Curve::kP521 };  // named curve
    default: return {};
  }
}

// Value of the SymCrypt integer at `va` (big endian), empty when there is none.
vector<BYTE> ReadInt(ULONG_PTR va, const unsigned char* heap, const HeapSegment& info, ProcessCapturer& capturer) {
  if (va < 0x10000) return {};
  vector<BYTE> head = Read(va, cng::kSymCryptIntHeader, heap, info, capturer);
  if (head.size() < cng::kSymCryptIntHeader || Get<DWORD>(head, 0) != cng::kSymCryptIntType) return {};
  DWORD cb = Get<DWORD>(head, 8);
  if (cb <= cng::kSymCryptIntHeader || cb - cng::kSymCryptIntHeader > kMaxIntBytes) return {};
  map<ULONG_PTR, SymInt> ints;
  CollectInts(Read(va, cb, heap, info, capturer), va, ints);
  auto it = ints.find(va);
  return it == ints.end() ? vector<BYTE>{} : it->second.be;
}

void ExtractEcc(ULONG_PTR handle, ULONG_PTR object, const vector<BYTE>& obj, const cng::ObjectHeader& h,
                const unsigned char* heap, const HeapSegment& info, ProcessCapturer& capturer, KeySet& keys,
                KeySet* unconfirmed) {
  // The private key is SYMCRYPT_ECKEY.piPrivateKey and is reported only when its public point d*G equals
  // SYMCRYPT_ECKEY.poPublicKey of the same object. Earlier versions reported every reachable integer of
  // the curve's length, unchecked: most of them were curve parameters, public coordinates or other keys.
  const DWORD alg = h.type & 0xFFFF;
  const vector<ecc::Curve> curves = CurvesOf(alg);
  auto check = [&](const vector<BYTE>& value, ULONG_PTR point, ecc::Confirmed* c) {
    for (ecc::Curve curve : curves) {
      vector<BYTE> p = Read(point, ecc::PointSize(curve, cng::kSymCryptIntHeader, cng::kSymCryptDigitBytes), heap,
                            info, capturer);
      if (!p.empty() && ecc::CheckKey(curve, value, p.data(), p.size(), cng::kSymCryptIntHeader,
                                      cng::kSymCryptDigitBytes, c))
        return true;
    }
    return false;
  };
  auto emit = [&](const ecc::Confirmed& c, const char* source) {
    if (ecc::IsCurveConstant(c.key)) return;
    map<string, vector<BYTE>> components{ { "d", c.key } };
    if (c.curve == ecc::Curve::kX25519) {
      components["u"] = c.x;
    } else {
      components["x"] = c.x;
      components["y"] = c.y;
    }
    keys.insert(make_shared<CNGKey>(AsymmetricAlgorithm(alg), c.key, handle, h.tag, h.type, move(components), true,
                                    map<string, string>{ { "curve", ecc::CurveName(c.curve) },
                                                         { "check", "public point" },
                                                         { "source", source },
                                                         { "byte_order", c.curve == ecc::Curve::kX25519
                                                                         ? "little (RFC 7748)" : "big" } }));
  };

  // Field path. A null piPrivateKey next to a public point is a public-only key (e.g. an imported peer key).
  vector<ULONG_PTR> points;
  bool public_only = false;
  ULONG_PTR eckey_va = Get<ULONG_PTR>(obj, cng::kEcKeyOffset);
  vector<BYTE> eckey = eckey_va >= 0x10000 ? Read(eckey_va, 0x20, heap, info, capturer) : vector<BYTE>{};
  if (!eckey.empty() && !curves.empty()) {
    for (const auto& layout : cng::kEcKeyLayouts) {
      ULONG_PTR point = Get<ULONG_PTR>(eckey, layout.public_key);
      ULONG_PTR priv = Get<ULONG_PTR>(eckey, layout.private_key);
      if (point < 0x10000) continue;
      points.push_back(point);
      if (priv == 0) public_only = true;
      vector<BYTE> d = ReadInt(priv, heap, info, capturer);
      ecc::Confirmed c;
      if (!d.empty() && check(d, point, &c)) {
        emit(c, "piPrivateKey");
        return;
      }
    }
  }

  // Fallback for layouts not measured: the integers reachable from the object (the candidates of earlier
  // versions), checked against the same public point. Candidates that fail are not keys; they are kept
  // only on request (scan --ecc-unconfirmed), as a diagnostic list.
  if (!unconfirmed && (public_only || points.empty())) return;
  const size_t want = CurveBytes(alg);
  vector<shared_ptr<Key>> rejected;
  for (const auto& [va, i] : ReachableInts(object, obj, heap, info, capturer)) {
    if (want ? i.be.size() > want || i.be.size() + 4 < want : i.be.size() > 66) continue;
    if (ecc::IsCurveConstant(i.be)) continue;
    ecc::Confirmed c;
    if (!public_only) {
      for (ULONG_PTR point : points) {
        if (!check(i.be, point, &c)) continue;
        emit(c, "reachable integer");
        return;
      }
    }
    if (!unconfirmed) continue;
    vector<BYTE> d(want > i.be.size() ? want - i.be.size() : 0, 0);
    d.insert(d.end(), i.be.begin(), i.be.end());
    rejected.push_back(make_shared<CNGKey>(AsymmetricAlgorithm(alg), d, handle, h.tag, h.type,
                                           map<string, vector<BYTE>>{ { "d", d } }, false,
                                           map<string, string>{ { "diagnostic", "unconfirmed candidate, not a key" } }));
  }
  if (unconfirmed) unconfirmed->insert(rejected.begin(), rejected.end());
}

void ExtractSecret(ULONG_PTR handle, const vector<BYTE>& obj, const cng::ObjectHeader& h, KeySet& keys) {
  // The raw secret (little endian) ends the object; its length is the field size of the curve.
  size_t len = CurveBytes(h.type & 0xFFFF);
  if (len == 0) len = 32;
  size_t off = h.size - 2 * kPtr;
  if (h.size < 2 * kPtr || off + len > obj.size()) return;
  vector<BYTE> secret(obj.begin() + off, obj.begin() + off + len);
  reverse(secret.begin(), secret.end());
  if (ecc::IsCurveConstant(secret)) return;
  keys.insert(make_shared<CNGKey>(CipherAlgorithm::kSecret, secret, handle, h.tag, h.type,
                                  map<string, vector<BYTE>>{}, false));
}

// Extracts the key material of one object; `handle` is the handle that points to it, or the object
// itself when it was found without a handle.
bool ExtractObject(ULONG_PTR handle, ULONG_PTR object, const unsigned char* heap, const HeapSegment& info,
                   ProcessCapturer& capturer, KeySet& keys, KeySet* unconfirmed) {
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
  else if (h.tag == cng::kRsaKeyTag)
    ExtractRsa(handle, obj, ReachableInts(object, obj, heap, info, capturer), h, heap, info, capturer, keys);
  else if (h.tag == cng::kEccKeyTag) ExtractEcc(handle, object, obj, h, heap, info, capturer, keys, unconfirmed);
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
      handles += ExtractObject(here, object, input_buffer, heap_info, capturer, keys, unconfirmed_.get());
    } else if (tag == cng::kSymmetricKeyTag || tag == cng::kRsaKeyTag || tag == cng::kEccKeyTag ||
               tag == cng::kSecretTag) {
      // Objects whose handle is in a heap we did not copy (or already freed) are found by their tag.
      // Keys reached both ways are deduplicated by the key set.
      objects += ExtractObject(here, here, input_buffer, heap_info, capturer, keys, unconfirmed_.get());
    }
  }
  printf(" [i] CNG: %zu handles and %zu objects followed, %zu keys extracted\n", handles, objects, keys.size());
  return keys;
}

}  // namespace key_scanner
