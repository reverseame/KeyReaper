#ifndef KEYSCANNER_H
#define KEYSCANNER_H

#include <windows.h>
#include <unordered_set>
#include <memory>

#include "key.h"
#include "process_capturer.h"
#include "scanners.h"
#include "program_result.h"

namespace key_scanner {

/** Milliseconds on the performance counter (for differences only). */
inline double NowMs() {
  static const double ticks_per_ms = [] {
    LARGE_INTEGER f;
    QueryPerformanceFrequency(&f);
    return static_cast<double>(f.QuadPart) / 1000.0;
  }();
  LARGE_INTEGER c;
  QueryPerformanceCounter(&c);
  return static_cast<double>(c.QuadPart) / ticks_per_ms;
}

/** Per-stage cost of the last DoScan (scan --timing). */
struct ScanStats {
  double enumerate_ms = 0;       // heap walk (or region enumeration, --scope private)
  double copy_ms = 0;            // copying the ranges out of the process (or dump)
  double scan_ms = 0;            // whole DoScan
  size_t ranges = 0;             // ranges copied
  ULONGLONG bytes_copied = 0;
  struct Scanner {
    std::string id;
    double ms;                   // summed over the ranges
    size_t keys_added;           // keys this scanner added to the set (duplicates of earlier scanners not counted)
  };
  std::vector<Scanner> scanners;
};

enum class OnDestroyAction {
  kKillProcess,
  kPauseProcess,
  kResumeProcess,
  kDoNothing,
};

enum class PauseStrategy {
  NtPauseProcess,
  AllThreadPause,
};

class ScannerFacade {

 public:
  // Constructors and destructor
  ScannerFacade(int pid, ScannerVector strategies, OnDestroyAction on_destroy = OnDestroyAction::kPauseProcess);
  /** Offline mode: scans a full-memory minidump instead of a live process (see ProcessCapturer). */
  ScannerFacade(const std::string& dump_path, ScannerVector strategies);
  ~ScannerFacade();

  // Proxy methods for handling the process
  error_handling::ProgramResult KillProcess(UINT exit_code = 0);
  error_handling::ProgramResult PauseProcess(PauseStrategy strategy, std::vector<DWORD> excluded_tids = std::vector<DWORD>(), bool force_pause = false);
  error_handling::ProgramResult ResumeProcess(bool force_resume = false);

  // Query
  bool IsProcessAlive() const;
  bool IsOffline() const { return capturer_.IsOffline(); }
  /** PID of the target (offline: the one recorded in the dump, 0 if absent). */
  DWORD GetPid() const { return capturer_.GetPid(); }
  std::unordered_set<std::shared_ptr<Key>, Key::KeyHashFunction, Key::KeyHashFunction> DoScan(process_manipulation::HeapEnumeration heap_enumeration);
  std::unordered_set<std::shared_ptr<Key>, Key::KeyHashFunction, Key::KeyHashFunction> GetKeys();  
  error_handling::ProgramResult ExportKeysToJSON(std::string output_json);
  /** The recovered keys as the JSON array that ExportKeysToJSON writes. */
  nlohmann::json GetKeysAsJSON() const;
  /** Writes `data` to `output_json` (overwritten) in the format of ExportKeysToJSON. */
  static error_handling::ProgramResult WriteJSON(const std::string& output_json, const nlohmann::json& data);
  error_handling::ProgramResult ExportKeysToBinary();

  // Strategies
  void AddScanners(ScannerVector scanners);

  bool StressTest(UINT runs, UINT expected_num_of_keys);

  const ScanStats& GetScanStats() const { return stats_; }
  /** Reads by the scanners outside the copied ranges: count and bytes. */
  size_t GetRemoteReads() const { return capturer_.GetRemoteReads(); }
  ULONGLONG GetRemoteReadBytes() const { return capturer_.GetRemoteReadBytes(); }

 private:
  void AddKeys(std::unordered_set<std::shared_ptr<Key>, Key::KeyHashFunction, Key::KeyHashFunction> keys);

  process_manipulation::ProcessCapturer capturer_;
  ScannerVector scanners_;
  std::unordered_set<std::shared_ptr<Key>, Key::KeyHashFunction, Key::KeyHashFunction> keys_;
  OnDestroyAction on_destroy_;
  DWORD pid_;
  ScanStats stats_;
};

} // namespace key_scanner

#endif
