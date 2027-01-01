#ifndef KEY_SCANNERS_H
#define KEY_SCANNERS_H

#include "key.h"
#include "process_capturer.h"
#include <vector>
#include <memory>
#include <unordered_set>
#include <iostream>

namespace key_scanner {

// abstract
class ScanStrategy {
 public:
  virtual ~ScanStrategy() = default;
  virtual std::unordered_set<std::shared_ptr<Key>, Key::KeyHashFunction, Key::KeyHashFunction> Scan(unsigned char* input_buffer, process_manipulation::HeapSegment heap_info, process_manipulation::ProcessCapturer& capturer) const = 0;

  // iostream output
  virtual std::string GetName() const { return "Unnamed scanner"; };
  // Name of the scanner on the command line (--scanners)
  virtual std::string GetId() const = 0;

 protected:
  void SetPid(DWORD pid) { pid_ = pid; };
  DWORD pid_;
};

class CryptoAPIScan : public ScanStrategy {
 public:
  /**
   * `export_keys`: export RSA and DSS keys by injecting the exporter DLL into the target and calling
   * CryptExportKey there (live scans only). Off by default: the injection runs code in the target and changes it.
   */
  explicit CryptoAPIScan(bool export_keys = false) : export_keys_(export_keys) {};
  std::unordered_set<std::shared_ptr<Key>, Key::KeyHashFunction, Key::KeyHashFunction> Scan(unsigned char* input_buffer, process_manipulation::HeapSegment heap_info, process_manipulation::ProcessCapturer& capturer) const override;

  static void InitializeCryptoAPI();
  /** 
   * From a list of function pointers, returns the pointers as a contiguous byte array
   * @param function_list Use `rsaenh_functions` or `dssenh_functions`
   */
  static std::vector<BYTE> GetCryptoAPIFunctionsPattern(std::vector<uintptr_t>& function_list);
  std::string GetName() const override { return "CryptoAPI Key Scanner"; };
  std::string GetId() const override { return "crapi"; };

 private:
  bool export_keys_;
  static bool cryptoapi_functions_initialized;
  static std::vector<uintptr_t> rsaenh_functions;
  static std::vector<uintptr_t> dssenh_functions;
  static HMODULE rsaenh_base_address;
  static HMODULE dssenh_base_address;
};

class CNGScan : public ScanStrategy {
 public:
  /**
   * `unconfirmed`: when not null, the elliptic-curve candidates whose public point does not match their key
   * object are added to it (a diagnostic list, not keys).
   */
  explicit CNGScan(std::shared_ptr<KeySet> unconfirmed = nullptr) : unconfirmed_(std::move(unconfirmed)) {};
  std::unordered_set<std::shared_ptr<Key>, Key::KeyHashFunction, Key::KeyHashFunction> Scan(unsigned char* input_buffer, process_manipulation::HeapSegment heap_info, process_manipulation::ProcessCapturer& capturer) const override;

  std::string GetName() const override { return "CNG Key Scanner"; };
  std::string GetId() const override { return "cng"; };

 private:
  std::shared_ptr<KeySet> unconfirmed_;
};

/**
 * Exported key blobs in the scanned memory: CryptoAPI PRIVATEKEYBLOB (BLOBHEADER + 'RSA2' RSAPUBKEY) and the
 * bare 'RSA2' RSAPUBKEY body, PLAINTEXTKEYBLOB; CNG BCRYPT_RSAPRIVATE_BLOB ('RSA2'), BCRYPT_RSAFULLPRIVATE_BLOB
 * ('RSA3'), BCRYPT_ECCPRIVATE_BLOB (P-256, P-384, P-521) and BCRYPT_KEY_DATA_BLOB ('KDBM'). An RSA blob counts
 * only when p * q == n, an ECC blob only when d * G is the blob's public point. Symmetric blobs are checked by
 * their header and length alone and reported as not validated.
 */
class BlobScan : public ScanStrategy {
 public:
  BlobScan() = default;
  std::unordered_set<std::shared_ptr<Key>, Key::KeyHashFunction, Key::KeyHashFunction> Scan(unsigned char* input_buffer, process_manipulation::HeapSegment heap_info, process_manipulation::ProcessCapturer& capturer) const override;

  std::string GetName() const override { return "Key Blob Scanner"; };
  std::string GetId() const override { return "blob"; };
};

class RoundKeyScan : public ScanStrategy {
 public:
  RoundKeyScan() = default;
  std::unordered_set<std::shared_ptr<Key>, Key::KeyHashFunction, Key::KeyHashFunction> Scan(unsigned char* input_buffer, process_manipulation::HeapSegment heap_info, process_manipulation::ProcessCapturer& capturer) const override;

  std::string GetName() const override { return "AES Round Key Scanner"; };
  std::string GetId() const override { return "roundkey"; };
};

class ScannerVector {
 public:
  explicit ScannerVector(std::unique_ptr<std::vector<std::unique_ptr<ScanStrategy>>> scanners);
  explicit ScannerVector() : scanners_(std::make_unique<std::vector<std::unique_ptr<ScanStrategy>>>()) {};

  // To allow iterators
  auto& front() { return scanners_->front(); }
  auto begin() { return scanners_->begin(); }
  auto end() { return scanners_->end(); }
  auto begin() const { return scanners_->begin(); }
  auto end() const { return scanners_->end(); }
  size_t size() const { return scanners_->size(); }
  void clear() { scanners_->clear(); }
  void push_back(std::unique_ptr<ScanStrategy> scanner) { scanners_->push_back(std::move(scanner)); }

 private:
  std::unique_ptr<std::vector<std::unique_ptr<ScanStrategy>>> scanners_;
};

class ScannerBuilder {
 public:
  ScannerBuilder() = default;

  void AddCryptoAPIScan(bool export_keys = false);
  void AddRoundKeyScan();
  void AddCNGScan(std::shared_ptr<KeySet> unconfirmed_ecc = nullptr);
  void AddBlobScan();

  ScannerVector GetScanners();

 private:
  bool do_crapi_structure_scan_ = false;
  bool crapi_export_keys_ = false;
  bool do_round_key_scan_ = false;
  bool do_cng_scan_ = false;
  bool do_blob_scan_ = false;
  std::shared_ptr<KeySet> unconfirmed_ecc_;
};

/**
 * `size` bytes at the remote address `va`: in the copy `input_buffer` of `heap_info` when the whole range lies
 * inside it, otherwise read from the process (or dump) into `copy`. nullptr when the range cannot be read in full.
 */
const BYTE* FetchRemote(ULONG_PTR va, size_t size, const unsigned char* input_buffer,
                        const process_manipulation::HeapSegment& heap_info,
                        process_manipulation::ProcessCapturer& capturer, std::vector<BYTE>& copy);

} // namespace key_scanner

#endif