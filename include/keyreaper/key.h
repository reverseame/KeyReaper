#ifndef KEY_H
#define KEY_H

#include <nlohmann/json.hpp>

#include <string>
#include <unordered_map>
#include <unordered_set>
#include <cstddef>
#include <memory>
#include <vector>
#include <map>
#include <optional>
#include <windows.h>
#include <wincrypt.h>
#include "cryptoapi.h"

#include "program_result.h"

namespace key_scanner {

// FROM MS-LEARN
// https://learn.microsoft.com/en-us/previous-versions/windows/desktop/legacy/jj650836(v=vs.85)
#define PLAINTEXTKEYBLOB_MAX_SIZE_BYTES 16
struct CRAPI_PLAINTEXTKEYBLOB {
  CRAPI_PLAINTEXTKEYBLOB(DWORD key_size, ALG_ID algo, const BYTE* key_bytes) {
        hdr.bType = PLAINTEXTKEYBLOB;
        hdr.bVersion = CUR_BLOB_VERSION;
        hdr.reserved = 0;
        hdr.aiKeyAlg = algo;

        ZeroMemory(rgbKeyData, PLAINTEXTKEYBLOB_MAX_SIZE_BYTES); // bytes
        if (key_size > PLAINTEXTKEYBLOB_MAX_SIZE_BYTES) {
          printf(" [x] Key size too big. Copying until maximum (max allowed: %u)\n", PLAINTEXTKEYBLOB_MAX_SIZE_BYTES);
          dwKeySize = PLAINTEXTKEYBLOB_MAX_SIZE_BYTES;
        } else {
          dwKeySize = key_size;
        }
        
        std::memcpy(rgbKeyData, key_bytes, static_cast<size_t>(dwKeySize));
      }
  CRAPI_PLAINTEXTKEYBLOB() : dwKeySize(0) {}

  bool isOk() {
    if (size() == 0) return false;
    return true;
  }

  /**
   * Returns the size of the whole structure
   */
  DWORD size() {
    if (dwKeySize == 0) return 0;
    return dwKeySize + sizeof(BLOBHEADER) + sizeof(DWORD);
  }

  DWORD key_size() {
    return dwKeySize;
  }

  BYTE* key_bytes() {
    return rgbKeyData;
  }

  BLOBHEADER hdr;
  DWORD dwKeySize;
  BYTE rgbKeyData[PLAINTEXTKEYBLOB_MAX_SIZE_BYTES];
};

size_t const kError = 0;
enum class CipherAlgorithm { kError, kUnknown, kAES, kRSA, kRC2, kRC4, kDES, k3DES, kSalsa20,
                             kDESX, k3DES112, kXTSAES, kChaCha20Poly1305, kDH, kDSA, kECDSA, kECDH, kSecret };

const std::unordered_map<CipherAlgorithm, std::string> cipher_to_string = {
  { CipherAlgorithm::kError, "Error" },
  { CipherAlgorithm::kUnknown, "Unknown" },
  { CipherAlgorithm::kAES, "AES" },
  { CipherAlgorithm::kRSA, "RSA" },
  { CipherAlgorithm::kRC2, "RC2" },
  { CipherAlgorithm::kRC4, "RC4" },
  { CipherAlgorithm::kDES, "DES" },
  { CipherAlgorithm::k3DES, "3DES" },
  { CipherAlgorithm::kSalsa20, "Salsa20" },
  { CipherAlgorithm::kDESX, "DESX" },
  { CipherAlgorithm::k3DES112, "3DES_112" },
  { CipherAlgorithm::kXTSAES, "XTS-AES" },
  { CipherAlgorithm::kChaCha20Poly1305, "CHACHA20_POLY1305" },
  { CipherAlgorithm::kDH, "DH" },
  { CipherAlgorithm::kDSA, "DSA" },
  { CipherAlgorithm::kECDSA, "ECDSA" },
  { CipherAlgorithm::kECDH, "ECDH" },
  { CipherAlgorithm::kSecret, "SECRET" },
};

const WCHAR* GetCipherNameFromAlgID(ALG_ID alg);

class KeyType {
 public:
  KeyType(DWORD key_size, CipherAlgorithm algorithm) :
      key_size_(key_size), algorithm_(algorithm) {};
  
  DWORD GetSize() const;
  CipherAlgorithm GetAlgorithm() const;
  std::string GetAlgorithmAsString() const;

 private:
  DWORD key_size_;
  CipherAlgorithm algorithm_;
};

class Key {
 public:
  Key() : cipher_type_(kError, CipherAlgorithm::kError), key_() {};
  Key(DWORD key_size, CipherAlgorithm algorithm, unsigned char* key);
  Key(const Key& other) :
      cipher_type_(other.cipher_type_),
      key_(other.key_ ? std::make_unique<std::vector<unsigned char>>(*other.key_) : nullptr),
      cipher_(other.cipher_) {};
  Key& operator=(const Key& other) = default;

  DWORD GetSize() const { return cipher_type_.GetSize(); };
  std::string GetAlgorithm() const { return cipher_type_.GetAlgorithmAsString(); };
  std::string GetCipherType() const;
  virtual std::vector<unsigned char> GetKey() const;
  virtual std::string GetKeyAsString() const;

  virtual error_handling::ProgramResult ExportKeyAsBinary(std::string out_file);
  virtual nlohmann::json GetKeyAsJSON() const;

  // Mode, IV and the other parameters of a symmetric key read from its object (null when there are none). Not
  // part of the key's identity: keys are still deduplicated by algorithm and value.
  const nlohmann::json& GetCipherParameters() const { return cipher_; }
  void SetCipherParameters(nlohmann::json cipher) { cipher_ = std::move(cipher); }

  bool operator==(const Key& other) const;

  struct KeyHashFunction {
    size_t operator()(const std::shared_ptr<Key>& key) const;
    bool operator()(const std::shared_ptr<Key>& lhs, const std::shared_ptr<Key>& rhs) const;
  };

 protected:
  void SetCipherType(KeyType type) { cipher_type_ = type; };
  KeyType cipher_type_;
  std::unique_ptr<std::vector<unsigned char>> key_;
  nlohmann::json cipher_;
};

/** Keys deduplicated by algorithm and value (the first record of a value is kept). */
using KeySet = std::unordered_set<std::shared_ptr<Key>, Key::KeyHashFunction, Key::KeyHashFunction>;

class CryptoAPIKey : public Key {
 public:
  CryptoAPIKey(ALG_ID alg, DWORD key_size, unsigned char* key, HCRYPTKEY oringial_handle);
  CryptoAPIKey(cryptoapi::RSAENH_CRYPTKEY* key_data, unsigned char* key, HCRYPTKEY oringial_handle);
  ALG_ID GetALG_ID() const;
  HCRYPTKEY GetOriginalHandle() const;
  bool IsSymmetricAlgorithm();
  bool IsAsymmetricAlgorithm();

  error_handling::ProgramResult ExportKeyAsBinary(std::string out_file) override;
  nlohmann::json GetKeyAsJSON() const override;

  bool operator==(const CryptoAPIKey& other) const;

 private:
  ALG_ID alg_id_;
  HCRYPTKEY original_handle_;
  error_handling::ProgramResult ExportAsBinaryGeneric(BYTE blob_type, std::string out_file);
};

/**
 * Key recovered from a CNG (BCrypt) key object. `key` holds the primary secret (symmetric key, ECC
 * private scalar, raw agreed secret, or p || q for RSA); `components` holds named big-endian values
 * (e.g. "p", "q", "n" for RSA). `validated` is false when the scanner could not check the material.
 * `info` holds further text fields of the JSON record (e.g. "curve").
 */
class CNGKey : public Key {
 public:
  CNGKey(CipherAlgorithm algorithm, std::vector<unsigned char> key, ULONG_PTR handle, DWORD object_tag,
         DWORD object_type, std::map<std::string, std::vector<unsigned char>> components = {},
         bool validated = true, std::map<std::string, std::string> info = {})
      : Key(static_cast<DWORD>(key.size()), algorithm, key.data()), handle_(handle), object_tag_(object_tag),
        object_type_(object_type), components_(std::move(components)), validated_(validated),
        info_(std::move(info)) {};

  nlohmann::json GetKeyAsJSON() const override;

 private:
  ULONG_PTR handle_;
  DWORD object_tag_;
  DWORD object_type_;
  std::map<std::string, std::vector<unsigned char>> components_;
  bool validated_;
  std::map<std::string, std::string> info_;
};

/**
 * Key read from an exported key blob found in memory (CryptoAPI PRIVATEKEYBLOB, PLAINTEXTKEYBLOB or the bare
 * RSAPUBKEY body of a private key; CNG BCRYPT_RSAPRIVATE/RSAFULLPRIVATE, ECCPRIVATE and KEY_DATA_BLOB).
 * `format` names the blob format, `address` is where the blob starts. `key` is p || q for RSA (big endian,
 * blob order), the private scalar for ECC and the key bytes for symmetric keys. `validated`: p * q == n, or
 * d * G equal to the blob's public point; symmetric blobs cannot be validated.
 */
class BlobKey : public Key {
 public:
  BlobKey(CipherAlgorithm algorithm, std::vector<unsigned char> key, std::string format, ULONG_PTR address,
          bool validated, std::map<std::string, std::vector<unsigned char>> components = {},
          std::map<std::string, std::string> info = {})
      : Key(static_cast<DWORD>(key.size()), algorithm, key.data()), format_(std::move(format)), address_(address),
        validated_(validated), components_(std::move(components)), info_(std::move(info)) {};

  nlohmann::json GetKeyAsJSON() const override;

 private:
  std::string format_;
  ULONG_PTR address_;
  bool validated_;
  std::map<std::string, std::vector<unsigned char>> components_;
  std::map<std::string, std::string> info_;
};

class CrAPIKeyWrapper {
 public:
  CrAPIKeyWrapper(HCRYPTKEY key_handle) : key_handle_(key_handle), algorithm_(0) {};
  std::vector<BYTE> GetSalt() {
    if (!salt_.has_value()) 
      salt_ = GetParameter(KP_SALT);
    return salt_.value();
  };

  ALG_ID GetAlgorithm() {
    if (algorithm_ == 0) {
      algorithm_ = *reinterpret_cast<ALG_ID*>(GetParameter(KP_ALGID).data());
    }
    return algorithm_;
  };

 protected:
  std::vector<BYTE> GetParameter(DWORD parameter);

 private:
  HCRYPTKEY key_handle_;
  std::optional<std::vector<BYTE>> salt_;
  ALG_ID algorithm_;
};

class CrAPIAESKeyWrapper : public CrAPIKeyWrapper {
 public:
  CrAPIAESKeyWrapper(HCRYPTKEY key_handle) : CrAPIKeyWrapper(key_handle) {};
  std::vector<BYTE> GetIV() {
    if (!initialization_vector_.has_value()) 
      initialization_vector_ = GetParameter(KP_IV);
    return initialization_vector_.value();
  };
  std::vector<BYTE> GetPadding() {
    if (!padding_.has_value()) 
      padding_ = GetParameter(KP_PADDING);
    return padding_.value();
  };
  std::vector<BYTE> GetMode() {
    if (!mode_.has_value()) 
      mode_ = GetParameter(KP_MODE);
    return mode_.value();
  };

 private:
  std::optional<std::vector<BYTE>> initialization_vector_;
  std::optional<std::vector<BYTE>> padding_;
  std::optional<std::vector<BYTE>> mode_;
};

} // namespace key_scanner

#endif  // KEY_H
