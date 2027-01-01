// Public-point check of elliptic-curve private keys (see ecc_check.h).
#include "ecc_check.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <set>
#include <string>

#include <bearssl_ec.h>

// BearSSL's i31 big-integer functions (src/inner.h, which is internal and C only).
extern "C" {
void br_i31_decode(uint32_t* x, const void* src, size_t len);
void br_i31_decode_reduce(uint32_t* x, const void* src, size_t len, const uint32_t* m);
uint32_t br_i31_iszero(const uint32_t* x);
uint32_t br_i31_ninv31(uint32_t x);
void br_i31_montymul(uint32_t* d, const uint32_t* x, const uint32_t* y, const uint32_t* m, uint32_t m0i);
}

using namespace std;

namespace ecc {

namespace {

vector<uint8_t> FromHex(const char* hex) {
  vector<uint8_t> out;
  string s(hex);
  if (s.size() % 2) s.insert(s.begin(), '0');
  for (size_t i = 0; i < s.size(); i += 2) out.push_back(static_cast<uint8_t>(stoul(s.substr(i, 2), nullptr, 16)));
  return out;
}

struct CurveDef {
  Curve curve;
  int bearssl_id;
  size_t bits;          // field size
  size_t scalar_bytes;  // private key length
  vector<uint8_t> p;    // field prime, big endian
  vector<uint8_t> n;    // group order, big endian
};

const CurveDef& Def(Curve curve) {
  static const array<CurveDef, 4> defs = {{
    { Curve::kP256, BR_EC_secp256r1, 256, 32,
      FromHex("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF"),
      FromHex("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551") },
    { Curve::kP384, BR_EC_secp384r1, 384, 48,
      FromHex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF"),
      FromHex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973") },
    { Curve::kP521, BR_EC_secp521r1, 521, 66,
      FromHex("1FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
              "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"),
      FromHex("1FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D0"
              "3BB5C9B8899C47AEBB6FB71E91386409") },
    { Curve::kX25519, BR_EC_curve25519, 255, 32,
      FromHex("7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFED"),
      FromHex("1000000000000000000000000000000014DEF9DEA2F79CD65812631A5CF5D3ED") },
  }};
  return defs[static_cast<size_t>(curve)];
}

vector<uint8_t> Strip(const vector<uint8_t>& be) {
  auto nz = find_if(be.begin(), be.end(), [](uint8_t b) { return b != 0; });
  return vector<uint8_t>(nz, be.end());
}

// a < b for big-endian integers without leading zeros.
bool Less(const vector<uint8_t>& a, const vector<uint8_t>& b) {
  if (a.size() != b.size()) return a.size() < b.size();
  return a < b;
}

size_t ElemSize(size_t bits, size_t digit_bytes) {
  // Curve25519 elements are those of a 256-bit field.
  const size_t digit_bits = 8 * digit_bytes;
  return (max<size_t>(bits, 256) + digit_bits - 1) / digit_bits * digit_bytes;
}

// Integers modulo the field prime, BearSSL i31 representation (up to 521 bits: 17 words and the header).
using Int = array<uint32_t, 20>;

class Field {
 public:
  explicit Field(const vector<uint8_t>& p) {
    br_i31_decode(m_.data(), p.data(), p.size());
    m0i_ = br_i31_ninv31(m_[1]);
  }
  Int FromBigEndian(const uint8_t* be, size_t len) const {
    Int x{};
    br_i31_decode_reduce(x.data(), be, len, m_.data());
    return x;
  }
  Int FromLittleEndian(const uint8_t* le, size_t len) const {
    vector<uint8_t> be(le, le + len);
    reverse(be.begin(), be.end());
    return FromBigEndian(be.data(), be.size());
  }
  Int PowerOfTwo(size_t r) const {
    vector<uint8_t> be(r / 8 + 1, 0);
    be[0] = static_cast<uint8_t>(1u << (r % 8));
    return FromBigEndian(be.data(), be.size());
  }
  // a * b / B mod p, where B is BearSSL's Montgomery factor; equalities below use the same number of
  // multiplications on both sides, so B cancels.
  Int Mul(const Int& a, const Int& b) const {
    Int d{};
    br_i31_montymul(d.data(), a.data(), b.data(), m_.data(), m0i_);
    return d;
  }
  bool Equal(const Int& a, const Int& b) const {
    const size_t words = (m_[0] + 31) >> 5;
    return memcmp(a.data(), b.data(), (words + 1) * sizeof(uint32_t)) == 0;
  }
  static bool IsZero(const Int& a) { return br_i31_iszero(a.data()) != 0; }

 private:
  Int m_{};
  uint32_t m0i_ = 0;
};

// Montgomery factors 2^r SymCrypt uses for the coordinates (and 1, for plain coordinates).
constexpr size_t kMontgomeryExponents[] = { 0, 256, 384, 512, 576, 640, 768, 1024 };

bool CheckWeierstrass(const CurveDef& c, const vector<uint8_t>& v, const uint8_t* point, size_t header,
                      size_t elem, Confirmed* out) {
  if (v.empty() || !Less(v, c.n)) return false;
  vector<uint8_t> d(c.scalar_bytes - v.size(), 0);
  d.insert(d.end(), v.begin(), v.end());
  array<uint8_t, 1 + 2 * 66> q{};
  const size_t qlen = br_ec_prime_i31.mulgen(q.data(), d.data(), d.size(), c.bearssl_id);
  const size_t len = (qlen - 1) / 2;
  if (qlen == 0 || q[0] != 0x04 || qlen != 1 + 2 * len) return false;

  Field f(c.p);
  const Int x = f.FromBigEndian(q.data() + 1, len), y = f.FromBigEndian(q.data() + 1 + len, len);
  const Int X = f.FromLittleEndian(point + header, elem);
  const Int Y = f.FromLittleEndian(point + header + elem, elem);
  const Int Z = f.FromLittleEndian(point + header + 2 * elem, elem);
  if (Field::IsZero(Z)) return false;
  const uint8_t one_be = 1;
  const Int one = f.FromBigEndian(&one_be, 1);
  // x = X / Z^2 and y = Y / Z^3 with X, Y, Z multiplied by R: x * Z^2 = X * R and y * Z^3 = Y * R^2.
  const Int xz2 = f.Mul(f.Mul(x, Z), Z);
  const Int yz3 = f.Mul(f.Mul(f.Mul(y, Z), Z), Z);
  for (size_t r : kMontgomeryExponents) {
    const Int R = f.PowerOfTwo(r);
    if (!f.Equal(xz2, f.Mul(f.Mul(X, R), one))) continue;
    if (!f.Equal(yz3, f.Mul(f.Mul(f.Mul(Y, R), R), one))) continue;
    out->curve = c.curve;
    out->key = d;
    out->x.assign(q.begin() + 1, q.begin() + 1 + len);
    out->y.assign(q.begin() + 1 + len, q.begin() + 1 + 2 * len);
    return true;
  }
  return false;
}

bool CheckX25519(const CurveDef& c, const vector<uint8_t>& v, const uint8_t* point, size_t header, size_t elem,
                 Confirmed* out) {
  // SymCrypt stores the clamped scalar k (2^254 <= k < 2^255, k = 0 mod 8) as k / 8 ("DivH" format), so
  // 2^251 <= v < 2^252: 32 bytes whose top byte is 0x08 to 0x0F.
  if (v.size() != 32 || v[0] < 0x08 || v[0] > 0x0F) return false;
  vector<uint8_t> k(32, 0);  // k = v << 3, big endian
  for (size_t i = 0; i < 32; i++) k[i] = static_cast<uint8_t>((v[i] << 3) | (i + 1 < 32 ? v[i + 1] >> 5 : 0));
  array<uint8_t, 32> u{};
  if (br_ec_c25519_i31.mulgen(u.data(), k.data(), k.size(), c.bearssl_id) != 32) return false;

  Field f(c.p);
  const Int U = f.FromLittleEndian(u.data(), u.size());
  const Int X = f.FromLittleEndian(point + header, elem);
  const Int Z = f.FromLittleEndian(point + header + elem, elem);
  if (Field::IsZero(Z)) return false;
  const uint8_t one_be = 1;
  const Int one = f.FromBigEndian(&one_be, 1);
  // u = X / Z, the Montgomery factor cancels: u * Z = X.
  if (!f.Equal(f.Mul(U, Z), f.Mul(X, one))) return false;
  // The private key as X25519 uses it (k = 8 v, already clamped), in the RFC 7748 encoding: little endian.
  out->curve = c.curve;
  out->key.assign(k.rbegin(), k.rend());
  out->x.assign(u.begin(), u.end());
  out->y.clear();
  return true;
}

}  // namespace

bool CheckAffine(Curve curve, const vector<uint8_t>& d, const uint8_t* x, const uint8_t* y, size_t len,
                 Confirmed* out) {
  if (curve == Curve::kX25519) return false;
  const CurveDef& c = Def(curve);
  const vector<uint8_t> v = Strip(d);
  if (v.empty() || !Less(v, c.n)) return false;
  vector<uint8_t> k(c.scalar_bytes - v.size(), 0);
  k.insert(k.end(), v.begin(), v.end());
  array<uint8_t, 1 + 2 * 66> q{};
  const size_t qlen = br_ec_prime_i31.mulgen(q.data(), k.data(), k.size(), c.bearssl_id);
  if (qlen != 1 + 2 * len || q[0] != 0x04) return false;
  if (memcmp(q.data() + 1, x, len) != 0 || memcmp(q.data() + 1 + len, y, len) != 0) return false;
  out->curve = curve;
  out->key = k;
  out->x.assign(x, x + len);
  out->y.assign(y, y + len);
  return true;
}

const char* CurveName(Curve curve) {
  switch (curve) {
    case Curve::kP256: return "P-256";
    case Curve::kP384: return "P-384";
    case Curve::kP521: return "P-521";
    case Curve::kX25519: return "X25519";
  }
  return "";
}

bool IsCurveConstant(const vector<uint8_t>& value) {
  static const set<vector<uint8_t>> constants = [] {
    set<vector<uint8_t>> s;
    for (const char* hex : {
           // P-256: p, n, a, b, Gx, Gy
           "FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF",
           "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551",
           "FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC",
           "5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B",
           "6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296",
           "4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5",
           // P-384
           "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF",
           "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973",
           "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFC",
           "B3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF",
           "AA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7",
           "3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F",
           // P-521
           "1FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
           "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
           "1FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D0"
           "3BB5C9B8899C47AEBB6FB71E91386409",
           "1FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
           "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFC",
           "51953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF109E156193951EC7E937B1652C0BD3BB1BF0"
           "73573DF883D2C34F1EF451FD46B503F00",
           "C6858E06B70404E9CD9E3ECB662395B4429C648139053FB521F828AF606B4D3DBAA14B5E77EFE75928FE1DC127A2FFA8D"
           "E3348B3C1856A429BF97E7E31C2E5BD66",
           "11839296A789A3BC0045C8A5FB42C7D1BD998F54449579B446817AFBD17273E662C97EE72995EF42640C550B9013FAD07"
           "61353C7086A272C24088BE94769FD16650",
           // Curve25519: p, order, A, base point u and v
           "7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFED",
           "1000000000000000000000000000000014DEF9DEA2F79CD65812631A5CF5D3ED",
           "076D06",
           "09",
           "20AE19A1B8A086B4E01EDD2C7748D14C923D4D7E6D7C61B229E9C5A27ECED3D9",
         })
      s.insert(Strip(FromHex(hex)));
    return s;
  }();
  return constants.count(Strip(value)) != 0;
}

size_t PointSize(Curve curve, size_t header, size_t digit_bytes) {
  const CurveDef& c = Def(curve);
  return header + (curve == Curve::kX25519 ? 2 : 3) * ElemSize(c.bits, digit_bytes);
}

bool CheckKey(Curve curve, const vector<uint8_t>& stored, const uint8_t* point, size_t point_size, size_t header,
              size_t digit_bytes, Confirmed* out) {
  if (!point || point_size < PointSize(curve, header, digit_bytes)) return false;
  const CurveDef& c = Def(curve);
  const vector<uint8_t> v = Strip(stored);
  const size_t elem = ElemSize(c.bits, digit_bytes);
  if (curve == Curve::kX25519) return CheckX25519(c, v, point, header, elem, out);
  return CheckWeierstrass(c, v, point, header, elem, out);
}

}  // namespace ecc
