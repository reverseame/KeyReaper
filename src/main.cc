#include <windows.h>

#include <intsafe.h>
#include <string>
#include <iostream>
#include <vector>
#include <map>
#include <stdlib.h>
#include <functional>
#include <filesystem>

#include <CLI/CLI.hpp>
#include <config.h>

#include "process_capturer.h"
#include "program_result.h"
#include "scanners.h"
#include "key_scanner.h"

using namespace process_manipulation;
using namespace key_scanner;
using namespace error_handling;
using namespace std;

namespace fs = std::filesystem;

enum class ActionOptions : int { kPause, kNtPause, kResume, kKill, kDoNothing };
enum class ScannerOptions : int { kCryptoAPIScan, kAESRoundKeyScan, kCNGScan, kBlobScan };

std::map<std::string, ActionOptions> actions_map {
  {"resume", ActionOptions::kResume },
  {"pause", ActionOptions::kPause},
  {"ntpause", ActionOptions::kNtPause},
  {"kill", ActionOptions::kKill},
  {"nothing", ActionOptions::kDoNothing},
};

std::map<std::string, ScannerOptions> scanners_map {
  {"roundkey", ScannerOptions::kAESRoundKeyScan },
  {"crapi", ScannerOptions::kCryptoAPIScan },
  {"cng", ScannerOptions::kCNGScan },
  {"blob", ScannerOptions::kBlobScan },
};

enum class ScopeOptions : int { kHeap, kPrivate };
std::map<std::string, ScopeOptions> scope_map {
  {"heap", ScopeOptions::kHeap },
  {"private", ScopeOptions::kPrivate },
};

std::map<std::string, HeapEnumeration> heap_map {
  {"walk", HeapEnumeration::kWalk },
  {"toolhelp", HeapEnumeration::kToolhelp },
  {"extended", HeapEnumeration::kExtended },
};

template <typename EnumClass>
std::string GetChoices(const std::map<std::string, EnumClass>& options_map, const std::string& description) {
  // Dynamically build the choices string from the map keys
  std::ostringstream choices;
  choices << description << " (";
  for (auto it = options_map.begin(); it != options_map.end(); ++it) {
    choices << it->first;
    if (std::next(it) != options_map.end()) {  // add comma if not the last element
      choices << ", ";
    }
  }
  choices << ")";
  return choices.str();
}

bool LoadConfig() {
  wstring config_file = L"config.toml";
  if (!fs::exists(config_file)) {
    wcout << "[!] Config file not found, creating a new one with the name: " << config_file << endl;
    ofstream empty_file(config_file);
  }
  
  ProgramResult result = Config::Instance().Load(config_file);
  if (result.IsErr()) {
    cerr << result.GetResultInformation() << endl;
    return false;
  }

  return true;
}

int main(int argc, char *argv[]) {
  const double main_start = NowMs();
  CLI::App app("@PROGRAM_NAME@: cryptographic key recovery for live processes");

  app.set_version_flag("-v,--version", "@PROGRAM_NAME@ version @PROJECT_VERSION@, commit @KR_COMMIT@");

  // CUSTOM PARSERS
  auto actions_transformer = CLI::Transformer(actions_map, CLI::ignore_case)
    .description(GetChoices<ActionOptions>(actions_map, "Actions"));
  auto scanners_transformer = CLI::Transformer(scanners_map, CLI::ignore_case)
    .description(GetChoices<ScannerOptions>(scanners_map, "Scanners"));
  auto heap_transformer = CLI::Transformer(heap_map, CLI::ignore_case)
    .description(GetChoices<HeapEnumeration>(heap_map, "Heap enumeration"));
  auto scope_transformer = CLI::Transformer(scope_map, CLI::ignore_case)
    .description(GetChoices<ScopeOptions>(scope_map, "Scope"));

  // INPUT VARIABLES
  ActionOptions action_after{ActionOptions::kDoNothing};
  ActionOptions action_before{ActionOptions::kDoNothing};
  std::vector<ScannerOptions> scanners;
  string output_json = "";
  unsigned int pid = 0;
  std::vector<unsigned long> excluded_threads;
  bool output_binary_keys = false;
  bool extended_search_enabled = false;
  string dump_path = "";
  bool timing = false;
  bool ecc_unconfirmed = false;
  bool capi_export = false;
  ScopeOptions scope{ScopeOptions::kHeap};
  HeapEnumeration heap_enumeration{HeapEnumeration::kWalk};

  // KEY SCANNING
  CLI::App* scan_subcommand = app.add_subcommand("scan", "Scan for keys in the process. It is possible to add more than one at a time");
  app.require_subcommand(1);
  auto before_option = scan_subcommand->add_option("-b,--before", action_before, "Action to perform before the scan over the threads of the process")
    ->transform(actions_transformer);
  auto after_option = scan_subcommand->add_option("-a,--after", action_after, "Action to perform after the scan over the threads of the process")
    ->transform(actions_transformer);

  scan_subcommand->add_option("-o,--output", output_json, 
  "Output file for the keys JSON. If not specified, no file is exported."
  "If a file exists with the same name, it gets overwritten.");

  auto pid_option = scan_subcommand->add_option("-p,--pid", pid, "PID of the target process (required unless --dump is given)")
    ->check(CLI::NonNegativeNumber);

  auto dump_option = scan_subcommand->add_option("--dump", dump_path,
  "Offline input: scan a full-memory minidump (MiniDumpWithFullMemory; with MiniDumpWithFullMemoryInfo for the exact "
  "region map) instead of a live process. The heaps are found with the same heap walk on the dumped memory, and the "
  "same scanners run on them. Nothing is injected, so CryptoAPI key blobs that need CryptExportKey in the target "
  "(RSA/DSS) are not exported. Use the build of the target's bitness (x86 for WoW64 processes). The output JSON is "
  "{\"keys\": [...], \"run\": {\"mode\": \"offline\", ...}}.")
    ->check(CLI::ExistingFile)
    ->excludes(pid_option)
    ->excludes(before_option)
    ->excludes(after_option);
  
  scan_subcommand->add_flag("-x", extended_search_enabled, "Same as --heap extended: finds heap segments by scanning the memory regions for segment headers (NT Heaps only).")
    ->default_val(false);

  scan_subcommand->add_option("--heap", heap_enumeration,
  "Heap enumeration. walk (default): every segment, large (VirtualAlloc'd) block and Segment Heap structure of every heap, "
  "including heaps found by their header but absent from the PEB. toolhelp: the Toolhelp heap list and the committed "
  "regions of the reservation holding each heap's base and first block (the capture of earlier versions).")
    ->transform(heap_transformer);

  scan_subcommand->add_option("--scope", scope,
  "Memory the scanners run on. heap (default): the heaps (see --heap). private: every committed MEM_PRIVATE region "
  "with a writable protection (PAGE_READWRITE, PAGE_WRITECOPY and their execute variants) except guard pages, "
  "instead of the heaps (thread stacks and VirtualAlloc'd buffers included; image sections and mapped views not); "
  "overrides --heap and -x.")
    ->transform(scope_transformer);

  scan_subcommand->add_option("--scanners", scanners, "Scanners to extract keys with")
    ->required()
    ->expected(1, -1)
    ->transform(scanners_transformer);

  scan_subcommand->add_flag("--bin", output_binary_keys, "Set this flag to export all found keys in binary format. Keys are named and enumerated starting by zero");

  scan_subcommand->add_flag("--timing", timing,
  "Per-stage timing: process capture, before action (suspend), heap enumeration, copy, each scanner, console report, "
  "export, after action (resume) and total, plus the bytes copied. Printed at the end and, with -o, written to the JSON, "
  "which becomes {\"keys\": [...], \"run\": {...}}; with --timing the JSON is written after the after action, "
  "and also when no key was found.");

  scan_subcommand->add_flag("--capi-export", capi_export,
  "Live scans: export CryptoAPI RSA and DSS keys by injecting injectable_server_<arch>.dll into the target and calling "
  "CryptExportKey there (off by default). The injection allocates memory and runs a thread in the target, and the "
  "DLL loads only if the target finds the Visual C++ runtime it imports (MSVCP140, VCRUNTIME140). Without this option "
  "nothing is injected: RSA private keys of rsaenh are read by the cng scanner from the key objects rsaenh keeps, "
  "DSS keys are not recovered. Not allowed with --dump (nothing can be exported from a dump).")
    ->excludes(dump_option);

  scan_subcommand->add_flag("--ecc-unconfirmed", ecc_unconfirmed,
  "Diagnostic (off by default): also list the elliptic-curve candidates of the CNG scanner whose public point does "
  "not match their key object. They are not keys and are not part of the key list: they are printed after it and, "
  "with -o, written to the JSON under \"ecc_unconfirmed\" (the JSON becomes {\"keys\": [...], \"run\": {...}, "
  "\"ecc_unconfirmed\": [...]}).");

  // PROCESS SUBCOMMAND
  CLI::App* process_subcommand = app.add_subcommand("proc", "For manipulating all threads of the target process");
  process_subcommand->add_option("-p,--pid", pid, "PID of the target process")
    ->required()
    ->check(CLI::PositiveNumber);
  process_subcommand->add_option("-a,--action", action_before, "Action to perform")
    ->required()
    ->transform(actions_transformer);


  // TODO: THREAD HANDLING
  scan_subcommand->add_option("-e,--exclude-threads", excluded_threads, "Thread IDs to exclude from the pause. Will not work with ntpause")
    ->check(CLI::PositiveNumber)
    ->excludes(dump_option);

  process_subcommand->add_option("-e,--exclude-threads", excluded_threads, "Thread IDs to exclude from the pause. Will not work with ntpause")
  ->check(CLI::PositiveNumber);

  // Macro for parsing and error checking (will exit if parsing fails)
  CLI11_PARSE(app, argc, argv);
  const bool offline = !dump_path.empty();
  if (scan_subcommand->parsed() && !offline && pid_option->count() == 0) {
    cerr << "--pid is required (or --dump for offline input)\n";
    return 106;  // CLI11's exit code for a missing required option
  }

  if (!LoadConfig()) {
    cerr << "[x] An error happened while loading the configuration\n";
    return 1;
  }

  cout << "[i] @PROGRAM_NAME@ @PROJECT_VERSION@, commit @KR_COMMIT@" << endl;
  if (offline) cout << "[i] Offline input: " << dump_path << endl;
  else cout << "[i] Capturing PID: " << pid << endl;
  double t = NowMs();
  auto scanner = [&]() -> ScannerFacade {
    if (offline) return ScannerFacade(dump_path, ScannerVector());
    return ScannerFacade(pid, ScannerVector(), OnDestroyAction::kDoNothing);
  }();
  const double capture_ms = NowMs() - t;
  if (!offline && !scanner.IsProcessAlive()) {
    printf("[x] Process is not alive");
    exit(1);
  }

  // PRE-SCAN ACTIONS
  t = NowMs();
  bool before_ok = true;
  {
    if (action_before != ActionOptions::kDoNothing) {
      ProgramResult pr =
      (action_before == ActionOptions::kResume) ? scanner.ResumeProcess(true) :
      (action_before == ActionOptions::kNtPause) ? scanner.PauseProcess(PauseStrategy::NtPauseProcess) :
      (action_before == ActionOptions::kPause) ? scanner.PauseProcess(PauseStrategy::AllThreadPause, excluded_threads) :
      (action_before == ActionOptions::kKill) ? scanner.KillProcess() :
      ErrorResult("Invalid option");

      before_ok = pr.IsOk();
      cout << pr.GetResultInformation() << endl;
    } else {
      // else: perform no action over the process threads (only extract keys)
      printf(" [i] No action selected, proceeding to scan\n");
    }
  }

  const double before_ms = NowMs() - t;

  // proc: the action is all there is to do. Exit code 0 when it succeeded, 1 otherwise.
  if (process_subcommand->parsed())
    return before_ok ? 0 : 1;

  if (action_before == ActionOptions::kKill)
    return 0;

  // The JSON document {"keys", "run"} (offline input, --timing or --ecc-unconfirmed) is written at the end, after
  // the after action.
  const bool write_document = !output_json.empty() && (offline || timing || ecc_unconfirmed);
  shared_ptr<KeySet> unconfirmed_ecc = ecc_unconfirmed ? make_shared<KeySet>() : nullptr;
  nlohmann::json keys_json;
  double report_ms = 0, export_ms = 0, after_ms = 0;

  // SCANNING
  {
    if (scanners.empty()) {
      printf(" [x] No scanner selected\n");
      exit(2);
    }

    auto sb = ScannerBuilder();
    for (auto scanner : scanners) {
      if (scanner == ScannerOptions::kCryptoAPIScan) sb.AddCryptoAPIScan(capi_export);
      else if (scanner == ScannerOptions::kAESRoundKeyScan) sb.AddRoundKeyScan();
      else if (scanner == ScannerOptions::kCNGScan) sb.AddCNGScan(unconfirmed_ecc);
      else if (scanner == ScannerOptions::kBlobScan) sb.AddBlobScan();
    }

    scanner.AddScanners(sb.GetScanners());

    printf("Starting key scan\n");
    auto keys = scanner.DoScan(scope == ScopeOptions::kPrivate ? HeapEnumeration::kPrivate :
                               extended_search_enabled ? HeapEnumeration::kExtended : heap_enumeration);

    t = NowMs();
    printf("All found keys: \n");
    unsigned int i = 1;
    for (auto &key : keys) {

      cout << " Key [" << i++ << "/" << keys.size() << "]: " << endl;
      cout << "  * Type: " << key->GetAlgorithm() << endl << "  * Size: " << key->GetSize() << " bytes" << endl << endl;
      ProcessCapturer::PrintMemory(&key->GetKey()[0], key->GetSize());
      if (!key->GetCipherParameters().is_null()) cout << "  * Cipher: " << key->GetCipherParameters().dump() << endl;

      printf("---\n\n");
    }
    if (unconfirmed_ecc) {
      printf("Unconfirmed elliptic-curve candidates (diagnostic, not keys): %zu\n", unconfirmed_ecc->size());
      for (auto& candidate : *unconfirmed_ecc) cout << "  " << candidate->GetKeyAsString() << endl;
    }
    report_ms = NowMs() - t;

    t = NowMs();
    if (write_document) {
      keys_json = scanner.GetKeysAsJSON();
    } else if (output_json != "") {
      cout << scanner.ExportKeysToJSON(output_json).GetResultInformation() << std::endl;
    }

    if (output_binary_keys) {
      cout << " [i] Exporting keys in binary format\n";
      cout << scanner.ExportKeysToBinary().GetResultInformation() << std::endl;
    }
    export_ms = NowMs() - t;
  }

  // POST-SCAN ACTIONS
  t = NowMs();
  {
    if (action_after != ActionOptions::kDoNothing) {
      ProgramResult pr =
        (action_after == ActionOptions::kResume) ? scanner.ResumeProcess(true) :
        (action_after == ActionOptions::kNtPause) ? scanner.PauseProcess(PauseStrategy::NtPauseProcess) :
        (action_after == ActionOptions::kPause) ? scanner.PauseProcess(PauseStrategy::AllThreadPause) :
        (action_after == ActionOptions::kKill) ? scanner.KillProcess() :
        ErrorResult("Invalid option");

      cout << pr.GetResultInformation() << endl;
    } else {
      // else: perform no action over the process threads (only extract keys)
      printf(" [i] No post action selected\n");
    }
  }
  after_ms = NowMs() - t;

  if (offline || timing || ecc_unconfirmed) {
    const ScanStats& stats = scanner.GetScanStats();
    nlohmann::json run = {
      {"version", "@PROJECT_VERSION@"},
      {"commit", "@KR_COMMIT@"},
      {"mode", offline ? "offline" : "live"},
      {"pid", scanner.GetPid()},
      {"ranges", stats.ranges},
      {"bytes_copied", stats.bytes_copied},
    };
    if (offline) run["dump"] = dump_path;
    run["scope"] = scope == ScopeOptions::kPrivate ? "private" : "heap";
    if (timing) {
      nlohmann::json scanner_ms = nlohmann::json::object(), scanner_keys = nlohmann::json::object();
      for (const auto& s : stats.scanners) {
        scanner_ms[s.id] = s.ms;
        scanner_keys[s.id] = s.keys_added;
      }
      run["keys_added"] = scanner_keys;
      run["remote_reads"] = scanner.GetRemoteReads();
      run["remote_read_bytes"] = scanner.GetRemoteReadBytes();
      run["timing_ms"] = {
        {"capture", capture_ms},           // opening the process (SeDebugPrivilege, OpenProcess) or the dump
        {"before_action", before_ms},      // -b (suspend)
        {"heap_enumeration", stats.enumerate_ms},
        {"copy", stats.copy_ms},
        {"scanners", scanner_ms},
        {"scan", stats.scan_ms},           // enumeration + copy + scanners
        {"report", report_ms},             // console listing of the keys
        {"export", export_ms},             // JSON of the keys (and --bin files)
        {"after_action", after_ms},        // -a (resume)
        {"total", NowMs() - main_start},   // up to here; the JSON file write is not included
      };
      cout << "[i] Timing (ms): " << run["timing_ms"].dump() << ", bytes copied: " << stats.bytes_copied << endl;
    }
    if (write_document) {
      nlohmann::json document = {{"keys", keys_json}, {"run", run}};
      if (unconfirmed_ecc) {
        nlohmann::json list = nlohmann::json::array();
        for (auto& candidate : *unconfirmed_ecc) list += candidate->GetKeyAsJSON();
        document["ecc_unconfirmed"] = list;
      }
      cout << ScannerFacade::WriteJSON(output_json, document).GetResultInformation() << std::endl;
    }
  }

  return 0;
}
