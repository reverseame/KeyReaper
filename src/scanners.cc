#include <memory>
#include <windows.h>
#include <functional>
#include <algorithm>
#include <iostream>
#include <iterator>
#include <set>
#include <string>

#include "cng.h"
#include "key.h"
#include "scanners.h"
#include "process_capturer.h"
#include "cryptoapi.h"
#include "injection/custom_ipc.h"
#include <aes.h>

using namespace std;
using ProcessCapturer = process_manipulation::ProcessCapturer;
using HeapSegment = process_manipulation::HeapSegment;


namespace key_scanner {

void ScannerBuilder::AddCryptoAPIScan(bool export_keys) {
  do_crapi_structure_scan_ = true;
  crapi_export_keys_ = export_keys;
}

void ScannerBuilder::AddRoundKeyScan() {
  do_round_key_scan_ = true;
}

void ScannerBuilder::AddCNGScan(shared_ptr<KeySet> unconfirmed_ecc) {
  do_cng_scan_ = true;
  unconfirmed_ecc_ = move(unconfirmed_ecc);
}

void ScannerBuilder::AddBlobScan() {
  do_blob_scan_ = true;
}

ScannerVector ScannerBuilder::GetScanners() {

  unique_ptr<vector<unique_ptr<ScanStrategy>>> strategies = make_unique<vector<unique_ptr<ScanStrategy>>>();

  // Structural scanners first: duplicates are dropped on insertion, so the key keeps the richer
  // record (handle, algorithm, components) instead of the bare one from the round-key search.
  if (do_crapi_structure_scan_) {
    strategies->push_back(make_unique<CryptoAPIScan>(crapi_export_keys_));
  }

  if (do_cng_scan_) {
    strategies->push_back(make_unique<CNGScan>(unconfirmed_ecc_));
  }

  // After the object scanners (a key found in its object keeps that record) and before the round-key search.
  if (do_blob_scan_) {
    strategies->push_back(make_unique<BlobScan>());
  }

  if (do_round_key_scan_) {
    RoundKeyScan s = RoundKeyScan();
    strategies->push_back(make_unique<RoundKeyScan>(s));
  }

  return ScannerVector(move(strategies));
}

bool InitializeDLLPointers(HMODULE cryptoapi_module, vector<uintptr_t>& function_list) {
  for (string func_name : cryptoapi::cryptoapi_function_names) {
    FARPROC func_address = GetProcAddress(cryptoapi_module, func_name.c_str());

    if (func_address != NULL) {
      // Cast and add it to the list with all the functions
      function_list.push_back(reinterpret_cast<uintptr_t>(func_address));

    } else {
      cerr << " [x] Could not initialize a function pointer to " << func_name << endl;
      cerr << "   * " << error_handling::GetLastErrorAsString() << endl;
      return false;
    }
  }
  return true;
}

HMODULE CryptoAPIScan::rsaenh_base_address = NULL;
HMODULE CryptoAPIScan::dssenh_base_address = NULL;
vector<uintptr_t> CryptoAPIScan::rsaenh_functions = vector<uintptr_t>();
vector<uintptr_t> CryptoAPIScan::dssenh_functions = vector<uintptr_t>();
bool CryptoAPIScan::cryptoapi_functions_initialized = false;

void CryptoAPIScan::InitializeCryptoAPI() {
  if (!cryptoapi_functions_initialized) {
    rsaenh_functions.clear();

    if (rsaenh_base_address == NULL) rsaenh_base_address = LoadLibraryA("rsaenh.dll");
    if (dssenh_base_address == NULL) dssenh_base_address = LoadLibraryA("dssenh.dll");

    if (rsaenh_base_address != NULL)
      cryptoapi_functions_initialized = InitializeDLLPointers(rsaenh_base_address, rsaenh_functions);
    else printf(" [x] Could not initialize rsaenh.dll\n");

    if (dssenh_base_address != NULL) 
      cryptoapi_functions_initialized = InitializeDLLPointers(dssenh_base_address, dssenh_functions);
    else printf(" [x] Could not initialize dssenh.dll\n");
  }
}

unordered_set<HCRYPTKEY> SearchHCRYPTKEYs(unsigned char* input_buffer, process_manipulation::HeapSegment heap_info, vector<BYTE> byte_pattern) {
  auto found_hcryptkeys = unordered_set<HCRYPTKEY>();
  auto searcher = boyer_moore_horspool_searcher(byte_pattern.data(), byte_pattern.data() + byte_pattern.size());

  unsigned char* search_start = input_buffer;
  unsigned char* search_result;

  // While there are matches left
  while ((search_result = search(search_start, input_buffer + heap_info.GetSize(), searcher)) != input_buffer + heap_info.GetSize()) {
    uintptr_t position = search_result - input_buffer;

    HCRYPTKEY key = heap_info.GetBaseAddress() + position;
    found_hcryptkeys.insert(key);

    search_start = search_result + byte_pattern.size();
  }
  
  return found_hcryptkeys;
}

vector<BYTE> CryptoAPIScan::GetCryptoAPIFunctionsPattern(vector<uintptr_t>& function_list) {
  if (!cryptoapi_functions_initialized) return vector<BYTE>();

  uintptr_t pos = 0;
  size_t pattern_size = function_list.size() * sizeof(void*);
  vector<BYTE> byte_pattern = vector<BYTE>(pattern_size);
  for (auto& offset : function_list) {
    memcpy(byte_pattern.data() + pos, &offset, sizeof(void*));
    pos += sizeof(void*);
  }

  return byte_pattern;
}

/*
// KEY MANUAL EXTRACTION TEST
typedef NTSTATUS (NTAPI *PFN_NTDEVICEIOCONTROLFILE)(
  HANDLE FileHandle,
  HANDLE Event,
  PIO_APC_ROUTINE ApcRoutine,
  PVOID ApcContext,
  PIO_STATUS_BLOCK IoStatusBlock,
  ULONG IoControlCode,
  PVOID InputBuffer,
  ULONG InputBufferLength,
  PVOID OutputBuffer,
  ULONG OutputBufferLength
);

void GetPrivateRSAPair(unsigned char* input_buffer, HeapSegment heap_info) {

  // 1. Search for "RSA2" and copy the bytes
  // 2. Perform the same call as the CryptoAPI 
  
 HMODULE hNtdll = GetModuleHandleA("ntdll.dll");
  if (!hNtdll) {
    printf("Failed to get handle to ntdll.dll\n");
    return;
  }

  // Get the address of NtDeviceIoControlFile
  PFN_NTDEVICEIOCONTROLFILE NtDeviceIoControlFile =
    (PFN_NTDEVICEIOCONTROLFILE)GetProcAddress(hNtdll, "NtDeviceIoControlFile");
  if (!NtDeviceIoControlFile) {
    printf("Failed to get address of NtDeviceIoControlFile\n");
    return;
  }
  BYTE rsa2_pattern[] = { 
    'R', 'S', 'A', '2'
  };
  DWORD pattern_size = 4;
  DWORD rsa2_size = 0x2BC;
  auto rsa2_searcher = boyer_moore_horspool_searcher(rsa2_pattern, rsa2_pattern + pattern_size);
  
  size_t matches = 0;
  unsigned char* search_start = input_buffer;
  unsigned char* search_result;
  while((search_result = search(search_start, input_buffer + heap_info.GetSize(), rsa2_searcher)) != input_buffer + heap_info.GetSize()) {
    matches++;
    uintptr_t position = search_result - input_buffer;
    printf("[%zu] RSA2 shadow found [0x%p]\n", matches, (void*) position);
    ProcessCapturer::PrintMemory(search_result, rsa2_size, 0);

    search_start = search_result + pattern_size;
    getchar();
  }
  if (matches == 0) printf("No matches found\n");

  HANDLE hSourceProcess = OpenProcess(PROCESS_DUP_HANDLE, FALSE, 7892);
  if (!hSourceProcess) {
    printf("Failed to open source process: %lu\n", GetLastError());
    return;
  }

  HANDLE hTargetProcess = GetCurrentProcess(); // Duplicate into the current process
  HANDLE hDuplicatedHandle;

  if (DuplicateHandle(
    hSourceProcess,      // Source process
    (HANDLE) 0x12C,  // Handle to duplicate
    hTargetProcess,      // Target process
    &hDuplicatedHandle,  // New handle
    0,                   // Access rights (0 = same as source)
    FALSE,               // Not inheritable
    DUPLICATE_SAME_ACCESS)) { // Same access rights
    printf("Successfully duplicated handle\n");
  } else {
    printf("Failed to duplicate handle: %lu\n", GetLastError());
  }

  CloseHandle(hSourceProcess);

  IO_STATUS_BLOCK status_block;
  NTSTATUS res = NtDeviceIoControlFile(
    hDuplicatedHandle,
    0,
    0,
    0,
    &status_block,
    0x390012,
    search_result,
    rsa2_size,
    search_result,
    rsa2_size
  );
  printf("0x%X\n", res);
  ProcessCapturer::PrintMemory(search_result, rsa2_size, 0);
  getchar();
}

*/

void InjectExtractKeys(unordered_set<HCRYPTKEY> key_handles) {
  for (auto key : key_handles) {
    custom_ipc::SendKeyHandleToMailSlot(key);
  }
}

void ExtractRemoteKey(HCRYPTKEY key_handle, DWORD blob_type, cryptoapi::CryptoAPIProvider provider, unordered_set<shared_ptr<Key>, Key::KeyHashFunction, Key::KeyHashFunction>& key_set, ProcessCapturer& capturer) {
  vector<BYTE> key_blob;
  auto res = capturer.GetKeyBlobFromRemote(key_handle, blob_type, key_blob, provider);
  
  if (res.IsOk()) {
    BLOBHEADER* blob = reinterpret_cast<BLOBHEADER*>(key_blob.data());
    // printf("BLOB DATA:\n * ALG_ID: %X\n", blob->aiKeyAlg);
    // ProcessCapturer::PrintMemory(key_blob.data(), key_blob.size());
    key_set.insert(
      make_shared<CryptoAPIKey>(
        // TODO: replace the key_blob.size() for the actual key size
        CryptoAPIKey(blob->aiKeyAlg, key_blob.size(), key_blob.data(), key_handle)
      )
    );
  } 

  printf(" [%s][%s] (0x%p) %s\n",
      res.IsOk() ? "i" : "x",
      blob_type == PUBLICKEYBLOB ? "PUBK" : 
      blob_type == PRIVATEKEYBLOB ? "PRVK" :
      blob_type == PLAINTEXTKEYBLOB ? "PLAIN" : "UNKN",
    (void*) key_handle, res.GetResultInformation().c_str());
}

// Largest symmetric key rsaenh holds (RC2/RC4 allow up to 2048-bit keys); larger sizes come from structures
// that are not (or no longer) key objects.
constexpr uint32_t kMaxSymmetricKeyBytes = 256;

// `size` bytes at the remote address `va`: in the heap copy when the whole range lies inside it, otherwise read
// from the process into `copy`. nullptr when the range cannot be read in full. Nothing is dereferenced before
// this check: after CryptDestroyKey/CryptReleaseContext the handle may point to freed or reused memory.
const BYTE* FetchRemote(ULONG_PTR va, size_t size, const unsigned char* input_buffer, const HeapSegment& heap_info,
                        ProcessCapturer& capturer, vector<BYTE>& copy) {
  const ULONG_PTR base = heap_info.GetBaseAddress();
  const size_t heap_size = heap_info.GetSize();
  if (size == 0) return nullptr;
  if (va >= base && va - base <= heap_size && size <= heap_size - (va - base)) return input_buffer + (va - base);
  copy.assign(size, 0);
  SIZE_T got = 0;
  auto res = capturer.GetMemoryChunk(reinterpret_cast<LPCVOID>(va), size, copy.data(), &got);
  if (res.IsErr() || got != size) return nullptr;
  return copy.data();
}

// Mode, IV, padding and feedback length of an rsaenh symmetric key (layout in cryptoapi.h). `full`: the key data
// was read up to cng_key, so the chaining value of a non-final sequence is read from rsaenh's own CNG key.
nlohmann::json CapiCipherParameters(const cryptoapi::RSAENH_CRYPTKEY& kd, bool full, const unsigned char* input_buffer,
                                    const HeapSegment& heap_info, ProcessCapturer& capturer) {
  static const char* const modes[] = { "none", "CBC", "ECB", "OFB", "CFB", "CTS" };   // CRYPT_MODE_*
  static const char* const paddings[] = { "none", "PKCS5", "random", "zero" };          // *_PADDING
  nlohmann::json p;
  p["mode"] = kd.cipher_mode < size(modes) ? modes[kd.cipher_mode] : "unknown";
  p["mode_value"] = kd.cipher_mode;
  p["block_length"] = kd.block_len;
  if (kd.block_len == 0 || kd.block_len > sizeof kd.iv) return p;   // stream cipher (RC4): no IV or padding
  p["padding"] = kd.padding < size(paddings) ? paddings[kd.padding] : "unknown";
  p["padding_value"] = kd.padding;
  p["mode_bits"] = kd.mode_bits;
  p["iv"] = cng::Hex(kd.iv, kd.block_len);
  p["in_progress"] = kd.in_progress != 0;
  if (!full || (kd.cipher_mode != CRYPT_MODE_CBC && kd.cipher_mode != CRYPT_MODE_CFB)) return p;
  const ULONG_PTR handle_va = reinterpret_cast<ULONG_PTR>(kd.cng_key);
  if (handle_va < 0x10000) return p;
  vector<BYTE> handle_copy, object_copy;
  const BYTE* handle = FetchRemote(handle_va, cng::kKeyHandleSize, input_buffer, heap_info, capturer, handle_copy);
  if (!handle || *reinterpret_cast<const DWORD*>(handle) != cng::kKeyHandleSize ||
      *reinterpret_cast<const DWORD*>(handle + 4) != cng::kKeyHandleTag)
    return p;
  const ULONG_PTR object_va = *reinterpret_cast<const ULONG_PTR*>(handle + cng::kHandleObjectOffset);
  if (object_va < 0x10000) return p;
  const BYTE* object = FetchRemote(object_va, cng::kSymmetricKeyLengthOffset, input_buffer, heap_info, capturer,
                                   object_copy);
  if (!object || *reinterpret_cast<const DWORD*>(object + 4) != cng::kSymmetricKeyTag ||
      kd.block_len > cng::kSymmetricChainingMax)
    return p;
  p["chaining_value"] = cng::Hex(object + cng::kSymmetricChainingOffset, kd.block_len);
  return p;
}

// RSA and DSS keys of a handle: through the exporter DLL when `export_keys` is set (it injects into the target),
// otherwise only reported. The CNG scanner reads the private RSA keys of rsaenh from the MSRK objects rsaenh keeps.
void ExtractAsymmetric(HCRYPTKEY key_handle, cryptoapi::CryptoAPIProvider provider, bool export_keys,
                       unordered_set<shared_ptr<Key>, Key::KeyHashFunction, Key::KeyHashFunction>& key_set,
                       ProcessCapturer& capturer) {
  if (!export_keys) {
    printf(" [i] HCRYPTKEY 0x%p: %s key not exported (exporter off, see --capi-export)\n", (void*) key_handle,
           provider == cryptoapi::kDssEnh ? "DSS" : "RSA");
    return;
  }
  ExtractRemoteKey(key_handle, PRIVATEKEYBLOB, provider, key_set, capturer);
  ExtractRemoteKey(key_handle, PUBLICKEYBLOB, provider, key_set, capturer);
}

unordered_set<shared_ptr<Key>, Key::KeyHashFunction, Key::KeyHashFunction> ExtractKeys(unordered_set<HCRYPTKEY>& key_handles, unsigned char* input_buffer, HeapSegment heap_info, ProcessCapturer& capturer, cryptoapi::CryptoAPIProvider provider, bool export_keys) {
  auto found_keys = unordered_set<shared_ptr<Key>, Key::KeyHashFunction, Key::KeyHashFunction>();
  ULONG_PTR magic_constant;
  if (provider == cryptoapi::kDssEnh) magic_constant = DSSENH_CONSTANT;
  else if (provider == cryptoapi::kRsaEnh) magic_constant = RSAENH_CONSTANT;
  else {
    printf(" [x] Invalid provider, aborting\n");
    return found_keys;
  }

  for (auto key_handle : key_handles) {
    vector<BYTE> handle_copy, struct_copy, data_copy, key_copy;

    // The handle structure: the function-pointer pattern matched, but the XOR-ed pointer after it may lie
    // past the end of the heap copy.
    auto h_crypt_key = reinterpret_cast<const cryptoapi::HCRYPTKEY*>(
        FetchRemote(key_handle, sizeof(cryptoapi::HCRYPTKEY), input_buffer, heap_info, capturer, handle_copy));
    if (!h_crypt_key) {
      printf(" [x] HCRYPTKEY 0x%p: handle structure not readable, skipped\n", (void*) key_handle);
      continue;
    }

    ULONG_PTR unk_struct = (ULONG_PTR) (h_crypt_key->magic) ^ magic_constant; // virtual address
    auto unkown_struct_ptr = reinterpret_cast<const cryptoapi::unk_struct*>(
        FetchRemote(unk_struct, sizeof(cryptoapi::unk_struct), input_buffer, heap_info, capturer, struct_copy));
    if (!unkown_struct_ptr) {
      printf(" [x] HCRYPTKEY 0x%p: key structure 0x%p not readable, skipped\n", (void*) key_handle, (void*) unk_struct);
      continue;
    }

    // DSSENH
    if (provider == cryptoapi::CryptoAPIProvider::kDssEnh) {
      ExtractAsymmetric(key_handle, provider, export_keys, found_keys, capturer);
    
    // RSAENH
    } else if (provider == cryptoapi::CryptoAPIProvider::kRsaEnh) {
      // The fields up to the block length must be readable (as in every earlier version). The CNG key pointer
      // after them is optional: a key-data block that ends a readable range still gives its key.
      constexpr size_t kKeyDataRead = offsetof(cryptoapi::RSAENH_CRYPTKEY, unk5);
      ULONG_PTR ptr = (ULONG_PTR) unkown_struct_ptr->key_data;
      cryptoapi::RSAENH_CRYPTKEY key_data{};
      bool full = true;
      const BYTE* raw = FetchRemote(ptr, sizeof key_data, input_buffer, heap_info, capturer, data_copy);
      if (!raw) {
        full = false;
        raw = FetchRemote(ptr, kKeyDataRead, input_buffer, heap_info, capturer, data_copy);
      }
      if (!raw) {
        printf(" [x] HCRYPTKEY 0x%p: key data 0x%p not readable, skipped\n", (void*) key_handle, (void*) ptr);
        continue;
      }
      memcpy(&key_data, raw, full ? sizeof key_data : kKeyDataRead);

      DWORD alg = key_data.alg;
      if (alg >> 16) {  // ALG_IDs are 16-bit values; a pointer here means a freed or reused structure
        printf(" [x] HCRYPTKEY 0x%p: ALG_ID 0x%lX is not valid, skipped\n", (void*) key_handle, (unsigned long) alg);
        continue;
      }
      if ( alg == CALG_RSA_KEYX || alg == CALG_RSA_SIGN ) { // If asymmetric
        ExtractAsymmetric(key_handle, provider, export_keys, found_keys, capturer);
  
      } else { // symmetric algorithms
        uint32_t key_size = key_data.key_size;
        if (key_size == 0 || key_size > kMaxSymmetricKeyBytes) {
          printf(" [x] HCRYPTKEY 0x%p: key size %u is not valid, skipped\n", (void*) key_handle, key_size);
          continue;
        }
        auto key_bytes = FetchRemote((ULONG_PTR) key_data.key_bytes, key_size, input_buffer, heap_info, capturer,
                                     key_copy);
        if (!key_bytes) {
          printf(" [x] HCRYPTKEY 0x%p: key bytes 0x%p not readable, skipped\n", (void*) key_handle,
                 key_data.key_bytes);
          continue;
        }
        auto record = make_shared<CryptoAPIKey>(
            CryptoAPIKey(&key_data, const_cast<unsigned char*>(key_bytes), key_handle));
        record->SetCipherParameters(CapiCipherParameters(key_data, full, input_buffer, heap_info, capturer));
        found_keys.insert(record);
      }
    } else printf("[x] Unrecognized provider\n");
  }

  return found_keys;
}

// Offline: the provider's function pointers as loaded in the dumped process. The dump's module list gives the base
// of the module with the same file name and image size (the DLL loaded here, so the offsets agree). When it does
// not list it, the local addresses are kept, which holds for a dump taken on the same boot (system DLLs are mapped
// at the same base in every process).
vector<uintptr_t> DumpFunctions(const vector<uintptr_t>& local, HMODULE module, const wchar_t* name,
                                const ProcessCapturer& capturer) {
  if (!capturer.IsOffline() || module == NULL) return local;
  auto dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(module);
  auto nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(reinterpret_cast<const BYTE*>(module) + dos->e_lfanew);
  ULONG_PTR base = 0;
  bool found = capturer.GetDumpModuleBase(name, nt->OptionalHeader.SizeOfImage, &base);
  static set<wstring> reported;
  if (reported.insert(name).second) {
    if (found) wprintf(L" [i] Offline: %ls at %p in the dump (%p here)\n", name, (void*) base, (void*) module);
    else wprintf(L" [!] Offline: %ls (same image size) not in the dump's module list, local addresses kept\n", name);
  }
  if (!found) return local;
  vector<uintptr_t> out;
  for (auto f : local) out.push_back(f - reinterpret_cast<uintptr_t>(module) + base);
  return out;
}

unordered_set<shared_ptr<Key>, Key::KeyHashFunction, Key::KeyHashFunction> CryptoAPIScan::Scan(unsigned char *input_buffer, HeapSegment heap_info, ProcessCapturer& capturer) const {
  auto found_keys = unordered_set<shared_ptr<Key>, Key::KeyHashFunction, Key::KeyHashFunction>();

  InitializeCryptoAPI();
  if (cryptoapi_functions_initialized) {
    vector<uintptr_t> rsaenh = DumpFunctions(rsaenh_functions, rsaenh_base_address, L"rsaenh.dll", capturer);
    vector<uintptr_t> dssenh = DumpFunctions(dssenh_functions, dssenh_base_address, L"dssenh.dll", capturer);
    // RSAENH
    vector<BYTE> byte_pattern = GetCryptoAPIFunctionsPattern(rsaenh);
    auto rsaenh_key_handles = SearchHCRYPTKEYs(input_buffer, heap_info, byte_pattern);
    
    if (rsaenh_key_handles.size() != 0) {
      printf(" [i] %u RSAENH key handles found\n", rsaenh_key_handles.size());
      auto rsaenh_keys = ExtractKeys(rsaenh_key_handles, input_buffer, heap_info, capturer, cryptoapi::CryptoAPIProvider::kRsaEnh, export_keys_);
      found_keys.insert(rsaenh_keys.begin(), rsaenh_keys.end());
    } else printf(" [!] No matches for RSAENH keys\n");

    // DSSENH
    byte_pattern = GetCryptoAPIFunctionsPattern(dssenh);
    auto dssenh_key_handles = SearchHCRYPTKEYs(input_buffer, heap_info, byte_pattern);

    if (dssenh_key_handles.size() != 0) {
      printf(" [i] %u DSSENH key handles found\n", dssenh_key_handles.size());
      auto dss_keys = ExtractKeys(dssenh_key_handles, input_buffer, heap_info, capturer, cryptoapi::CryptoAPIProvider::kDssEnh, export_keys_);
      found_keys.insert(dss_keys.begin(), dss_keys.end());   
    } else printf(" [!] No matches for DSSENH keys\n");
    
  } else printf("Could not load initialize necessary CryptoAPI functions\n");
  return found_keys;
}

unordered_set<shared_ptr<Key>, Key::KeyHashFunction, Key::KeyHashFunction> RoundKeyScan::Scan(unsigned char *buffer, HeapSegment heap_info, ProcessCapturer& capturer) const {
  interrogate::interrogate_context ctx;
  int key_sizes[] = { 128, 192, 256 };
  auto found_keys = unordered_set<shared_ptr<Key>, Key::KeyHashFunction, Key::KeyHashFunction>();

  for (auto key_size : key_sizes) {
    ctx.keysize = key_size;
    ctx.from = 0;
    ctx.filelen = heap_info.GetSize();
    auto keys = interrogate::aes_search(&ctx, buffer);
    
    for (auto key : keys) {
      printf("FOUND KEY: \n");
      ProcessCapturer::PrintMemory(key.data(), key.size());
      found_keys.insert(
        make_shared<Key>(key.size(), CipherAlgorithm::kAES, key.data())
      );
    }
  }

  return found_keys;
}

ScannerVector::ScannerVector(unique_ptr<vector<unique_ptr<ScanStrategy>>> scanners) {
  scanners_ = move(scanners);
}

} // namespace key_scanner
