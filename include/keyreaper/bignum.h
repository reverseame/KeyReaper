#ifndef BIGNUM_H
#define BIGNUM_H

#include <windows.h>

#include <algorithm>
#include <cstdint>
#include <vector>

namespace key_scanner {

// Big-endian multiplication, enough to rebuild an RSA modulus from its primes (the result has no leading zeros).
inline std::vector<BYTE> Multiply(const std::vector<BYTE>& a, const std::vector<BYTE>& b) {
  // Schoolbook product on little-endian byte positions; the inner loop runs from the least significant
  // byte of b upwards so that each carry lands on the next, more significant, position.
  std::vector<uint32_t> r(a.size() + b.size(), 0);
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
  std::vector<BYTE> out(r.rbegin(), r.rend());
  auto nz = std::find_if(out.begin(), out.end(), [](BYTE x) { return x != 0; });
  out.erase(out.begin(), nz);
  return out;
}

}  // namespace key_scanner

#endif  // BIGNUM_H
