#ifndef ECC_CHECK_H
#define ECC_CHECK_H

#include <cstddef>
#include <cstdint>
#include <vector>

/*
 * Public-point check of elliptic-curve private keys read from CNG key objects. For a candidate private value
 * the public point d*G is computed (BearSSL, ec_prime_i31 for P-256/P-384/P-521, ec_c25519_i31 for X25519) and
 * compared with the public point SymCrypt keeps in the same key object (SYMCRYPT_ECPOINT).
 *
 * SYMCRYPT_ECPOINT as measured on Windows 10 22H2 and Windows 11 23H2/24H2 (r2-gtdiag): a header of 0x20 (x64)
 * or 0x10 (x86) bytes, then the coordinates, each a field element of ceil(bits / (8 * digit)) * digit bytes
 * (digit = 64 bytes on x64, 16 on x86) in little endian:
 *   P-256/P-384/P-521: Jacobian X, Y, Z in Montgomery form, x = X / Z^2, y = Y / Z^3 after removing R = 2^r
 *     (r = 256, 384, 512, 576 or 640 depending on curve, architecture and build);
 *   Curve25519: X, Z (u = X / Z).
 * The check tries the Montgomery factors 2^r for r in {0, 256, 384, 512, 576, 640, 768, 1024} and compares
 * x * Z^2 = X * R and y * Z^3 = Y * R^2 (mod p), or u * Z = X for Curve25519, so no inversion is needed.
 */
namespace ecc {

enum class Curve { kP256, kP384, kP521, kX25519 };

const char* CurveName(Curve curve);

/** A private key whose public point equals the one stored in its key object. */
struct Confirmed {
  Curve curve;
  // Private key: big endian, padded to the curve's scalar length; X25519: the scalar as used (8 times the
  // stored value), 32 bytes in the RFC 7748 encoding (little endian).
  std::vector<uint8_t> key;
  std::vector<uint8_t> x;    // public point: affine x and y, big endian (X25519: u, little endian)
  std::vector<uint8_t> y;
};

/** Bytes of a SYMCRYPT_ECPOINT of `curve` (header and coordinates). */
size_t PointSize(Curve curve, size_t header, size_t digit_bytes);

/**
 * True when `stored` (big endian, the value of the key's piPrivateKey integer; for Curve25519 SymCrypt's
 * DivH form, the clamped scalar divided by the cofactor 8) is a private key of `curve` whose public point is
 * the SYMCRYPT_ECPOINT at `point` (`point_size` bytes). Fills `out` when it is.
 */
bool CheckKey(Curve curve, const std::vector<uint8_t>& stored, const uint8_t* point, size_t point_size,
              size_t header, size_t digit_bytes, Confirmed* out);

/**
 * True when `d` (big endian, leading zeros allowed) is a private key of `curve` (P-256, P-384 or P-521) whose
 * public point d*G is the affine point (`x`, `y`), each big endian of the curve's coordinate length, as in a
 * BCRYPT_ECCKEY_BLOB. Fills `out` when it is.
 */
bool CheckAffine(Curve curve, const std::vector<uint8_t>& d, const uint8_t* x, const uint8_t* y, size_t len,
                 Confirmed* out);

/**
 * True when the big-endian integer `value` (leading zeros allowed) is a parameter of a supported curve: p, n,
 * a, b and the generator's coordinates of P-256, P-384 and P-521, and p, the order, A and the base point
 * (u, v) of Curve25519. SymCrypt keeps them in integers next to the keys, so they are never reported.
 */
bool IsCurveConstant(const std::vector<uint8_t>& value);

}  // namespace ecc

#endif  // ECC_CHECK_H
