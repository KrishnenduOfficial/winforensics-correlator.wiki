# Welcome to the Windows Forensic Timeline Correlator (WFCR) Wiki
The Windows Forensic Timeline Correlator (WFCR) is an automated, offline digital forensics and incident response (DFIR) engine designed to eliminate the triage bottleneck. By programmatically parsing, normalizing, and cross-referencing isolated Windows subsystem artifacts, WFCR transforms fragmented dead-box telemetry into a unified, chronologically synchronized master timeline.
This documentation serves as the comprehensive technical reference for the WFCR architecture, parsing logic, and automated heuristic engine.
## 1. Architectural Overview
During an enterprise intrusion, an adversary's actions are recorded across disparate, decentralized ledgers within the Windows NT kernel. WFCR operates as a centralized synthesis layer, utilizing a decoupled, event-driven architecture to process these artifacts without manual spreadsheet alignment.
The Processing Pipeline
 * ### Ingestion & Parsing: Raw binary files (Registry hives, ESE databases, MFT records) are ingested via isolated module parsers.
 * ### Temporal Normalization: Disparate timestamp formats (64-bit FILETIMEs, OLE Automation Dates) are mathematically synchronized to a strict UTC standard.
 * ### Relational Binding: Unlinked data points (e.g., opaque SRUM network IDs) are dynamically mapped to human-readable file paths and User Security Identifiers (SIDs).
 * ### Heuristic Cross-Examination: The correlation engine analyzes the normalized dataset to detect structural contradictions indicative of anti-forensic evasion.
 * ### Structured Export: The synthesized timeline is exported as SIEM-ready JSON Lines or Analyst-ready CSVs.
## 2. Supported Telemetry Subsystems
WFCR natively parses and cross-references the following core Windows artifacts:
 * ### NTFS Master File Table ($MFT): Extracts baseline filesystem timelines, tracking allocation status, and parsing both user-accessible $STANDARD_INFORMATION ($SI) and kernel-controlled $FILE_NAME ($FN) attributes.
 * ### Application Compatibility Cache (Shimcache): Parses the SYSTEM hive to extract the AppCompatCache binary blob, verifying historical binary execution, file paths, and last modified times across system reboots.
 * ### Amcache (Amcache.hve): Extracts detailed program inventory, unallocated execution records, and SHA-1/SHA-256 binary hashes from the application compatibility database.
 * ### Background / Desktop Activity Moderators (BAM/DAM): Traverses the SYSTEM hive to extract direct execution timestamps, mapping process executions directly to specific initiating User SIDs.
 * ### System Resource Usage Monitor (SRUDB.dat): Extracts granular network exfiltration metrics (Bytes Sent/Received) and application resource utilization from the diagnostic ESE database.
## 3. The Correlation & Heuristic Engine
WFCR shifts the analytical paradigm from basic data extraction to automated anomaly detection. The engine applies relational logic across artifact boundaries to expose advanced counter-forensic tradecraft.
Dynamic Schema Resolution (ESE Databases)
Microsoft frequently alters internal database column offsets during routine OS updates, breaking forensic tools that rely on hardcoded offsets. WFCR circumvents this through dynamic catalog discovery. When parsing SRUDB.dat, the engine interrogates the SruDbIdMapTable at runtime, decoding raw UTF-16LE binary blobs to accurately map network traffic spikes directly to the executing binary path and the user account, regardless of the underlying OS build.
## Automated Attribute Timestomping Detection
Adversaries frequently utilize APIs like SetFileTime to manipulate creation timestamps, blending malicious payloads into legitimate system directories.
 * ### The Heuristic: Standard user-mode APIs alter the $SI attribute but lack the kernel privileges required to manipulate the $FN attribute. WFCR automatically calculates the temporal drift between these two attributes. If the $FN creation timestamp chronologically post-dates the $SI timestamp beyond a legitimate patching threshold, the engine flags the record as artificially manipulated.
Ghost Execution Verification
A standard evasion tactic involves executing a staged payload and immediately utilizing a secure deletion utility (e.g., sdelete) to purge the binary from the disk, unallocating its $MFT record.
WFCR builds an in-memory hash set of all active, allocated paths from the $MFT. It then cross-references this set against the definitive execution proofs extracted from Shimcache, Amcache, and BAM. If a binary is proven to have executed but no longer exists in the allocated filesystem, the engine surfaces a high-priority Ghost Execution alert.
## 4. Software Engineering & DevSecOps Resiliency
WFCR is built to function reliably in production enterprise environments, specifically addressing the environmental fragility common in open-source DFIR scripts.
Import-Guard Fallback Pattern
Parsing proprietary ESE databases requires native C-bindings (libesedb / pyesedb), which frequently fail to compile on headless cloud runners or lightweight triage jump boxes. WFCR implements an import-guard fallback pattern with mock compatibility. If the native libraries are missing, the engine logs a warning, gracefully degrades by bypassing the SRUM parser, and continues full processing of the $MFT and Registry hives without crashing.
## Continuous Integration (CI/CD)
To prevent silent regressions during upstream dependency updates, WFCR enforces strict CI/CD matrices. Every codebase modification is subjected to automated test suites via GitHub Actions, validating static syntax, dependency isolation, and parsing logic across Python 3.10, 3.11, and 3.12 on native Windows Server virtual runners.
## 5. Operational Integration
WFCR provides outputs designed for seamless integration into existing Security Operations Center (SOC) workflows:
 * JSON Lines Format (--format json): Emits strictly typed, normalized JSON objects for automated ingestion into SIEM data lakes (Splunk, Elastic, MS Sentinel).
 * CSV Format (--format csv): Emits structured spreadsheet data optimized for immediate visual triage in utilities like Eric Zimmerman’s Timeline Explorer or Microsoft Excel.