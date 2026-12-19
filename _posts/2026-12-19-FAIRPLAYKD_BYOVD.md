---
title: "FairplayKD.sys - Auth Gate, Kernel Pool OOB Write, and SYSTEM LPE"
date: 2025-12-19
categories: [red-team]
tags: [rust, BYOVD, DRIVER]
---

**Target:** `FairplayKD.sys` v420.4552.61.64 (Multi Theft Auto: San Andreas anti-cheat driver)  
**Device:** `\\.\FairplayKD0`  
 
---

## 1. Executive Summary

`FairplayKD.sys` exposes a single IOCTL interface with ~40 commands. The dispatcher separates commands into:

1. **Ungated commands** (version query, ping, process/image hash registration, etc.).
2. **Gated commands** (kernel memory/search, file I/O, process inspection, token access, etc.), which are reachable only after the caller's **process ID** is present in the driver's allowlist.

The allowlist gate can be opened by `CMD 0x95`, which SHA-256 hashes 512 bytes from the calling process at fixed user-mode VAs `0x401200` and `0x8df500`. By placing the matching bytes from a **GTA:SA 1.0 US HOODLUM** image at those VAs, `CMD 0x95` succeeds and registers the caller's PID — even for an unprivileged process.

Once the gate is open, two notable issues are reachable:

- **Memory-corruption bug in `CMD 0x89`:** a 32-bit overflow check `(u32)(read_size + 4) <= OutputBufferLength` allows `read_size = 0xFFFFFFFC` to pass. The METHOD_BUFFERED `SystemBuffer` is sized to `max(InputBufferLength, OutputBufferLength)` (94 bytes in the PoC), while the handler's `NtReadFile` writes the whole 606-byte file into it and appends a 4-byte checksum at `SystemBuffer + file_size`. This produces an attacker-controlled kernel pool OOB write (~512 bytes past a 94-byte allocation) and `DeviceIoControl` still returns success with `"OOB!"` from the first 4 bytes.
- **Privilege escalation via `CMD 0x87` / `CMD 0x9b`:** these gated commands open arbitrary processes and their primary tokens through kernel-mode `ObOpenObjectByPointer`, so requesting `PROCESS_ALL_ACCESS` on `winlogon.exe` gives an unprivileged caller a full-access handle to a SYSTEM process. The PoC uses that handle to inject a `LoadLibraryW` remote thread into `winlogon`, whose embedded payload spawns a SYSTEM `cmd.exe` (`nt authority\system`).

---

## 2. Wire Protocol

All commands except `0x01` use:

```
[cmd: u32][version: u32 = 0x1A4][data...][checksum: u32]
```

The checksum is a custom rolling hash over the first `len - 4` bytes:

```
acc = 0x04661223
for i, b:
    shift = (i & 7) + 8
    acc = ((u32)b << shift) ^ (b + acc)   // 32-bit wrapping
```

The driver verifies the version field (`0x1A4`) and the checksum before dispatching. `CMD 0x01` is a raw 4-byte version query and requires `OutputBufferLength >= 8`.

---

## 3. Dispatcher and Auth Gate

The main dispatcher (`0x14000b750`) first checks a chain of ungated command IDs. If none match, it calls `FUN_1400023a0(1)`:

1. Calls the resolved function `PsGetCurrentProcessId()` to get the caller's PID.
2. Checks the PID against an allowlist:
   - count: `DAT_140017500`
   - entries: `DAT_140017508[]` (max 100)
3. If absent, calls `FUN_140001ec0()` (`CMD 0x95` handler) to try to register the caller.
4. Re-checks the allowlist; returns `0` only if the PID was added, otherwise `0xC0000001`.

### CMD 0x95 — 512-byte image hash registration

`FUN_140001ec0()` reads:

- 256 bytes from VA `0x401200`
- 256 bytes from VA `0x8df500`

from the **calling process**, hashes the concatenation with SHA-256, and compares the result against two constants:

```
0x140014220: b3e631f4c79f9c22768b77dea1159fca60e0261519154c94166a303381829265
0x140014240: a47e0cbe05b2fad35bb1e51c77007cd2baf9faea0c3e39d2b2db4440ff1d43a3
```

On match, `FUN_140001d10(current_pid)` adds the PID to the allowlist.

**Bypass used by the PoC:** the first accepted hash is the SHA-256 of those two 256-byte slices from the **GTA:SA 1.0 US HOODLUM** `gta_sa.exe` (14,383,616 bytes, MD5 `170b3a9108687b26da2d8901c6948a18`). The slices are embedded in the PoC (`MTA_SLICE_1`, `MTA_SLICE_2`) and mapped at the two fixed VAs with `VirtualAlloc`, so no game executable is needed.

`CMD 0x96` is the alternate registration path: it hashes a caller-supplied buffer of exactly `0x104` (260) bytes and compares it with:

```
0x140014200: cc16208d92bb6766385dfe80f87aaa8b5ca8e7f99f09497ec3c4154528658294b
```

---

## 4. Useful Post-Gate Commands

| Command | Handler / key logic | Purpose |
|---|---|---|
| `0x7a` | `MmGetSystemRoutineAddress` | Resolve kernel symbols; leaks KASLR (`NtCreateFile`, `ExAllocatePoolWithTag`, `PsLookupProcessByProcessId`). |
| `0x78` | `FUN_14000dbe0` | Arbitrary kernel memory read: copies `len` bytes from a caller-supplied kernel pointer to output. |
| `0x7b` | `FUN_1400117d0` | Kernel memory search (`RtlCompareMemory` / custom compare). |
| `0x87` | `FUN_14000e2b0` → `FUN_140005d80` | Opens a process by PID with arbitrary access mask: `PsLookupProcessByProcessId` + `ObOpenObjectByPointer(..., KernelMode, ...)`. |
| `0x89` | `FUN_14000d910` | Kernel file read as SYSTEM; **contains the OOB bug**. |
| `0x8a` | `FUN_14000d9b0` | Kernel file write. |
| `0x8d` | `RtlWriteRegistryValue` | Kernel registry value write. |
| `0x8f` | `RtlCreateRegistryKey` | Kernel registry key creation. |
| `0x9b` | `FUN_14000e310` → `FUN_140005e10` | Opens a process's primary token with arbitrary token access: `ObReferenceObjectByHandle` + `PsReferencePrimaryToken` + `ObOpenObjectByPointer(..., SeTokenObjectType, KernelMode)`. |

The `0x87` / `0x9b` pair is significant because `ObOpenObjectByPointer` with `AccessMode = KernelMode` (and no passed access state) installs handles into the caller's handle table with the requested access mask, avoiding the usual user-mode token access checks.

---

## 5. The CMD 0x89 Memory-Corruption Bug

### Request layout

`CMD 0x89` consumes:

```
+0x00  u32  cmd      = 0x89
+0x04  u32  version  = 0x1A4
+0x08  u32  path_len = UTF-16 path length (bytes, including NUL)
+0x0C  u32  read_size
+0x10  ...  UTF-16LE NT path + NUL
+end   u32  checksum
```

Dispatcher check:

```
InputBufferLength == path_len + 0x14
```

Handler check (`FUN_14000d910`):

```
if (OutputBufferLength < read_size + 4) return STATUS_BUFFER_TOO_SMALL;
```

The addition is 32-bit and wraps.

### Trigger math

Choose:

```
read_size = 0xFFFFFFFC
read_size + 4 == 0x00000000 <= OutputBufferLength (4)
```

So the check always passes when `OutputBufferLength = 4`.

For `METHOD_BUFFERED`, the I/O manager allocates the system buffer with:

```
max(InputBufferLength, OutputBufferLength)
```

The PoC uses a 94-byte input (`path_len = 74`) and `OutputBufferLength = 4`, so the `SystemBuffer` is only **94 bytes**. The handler then:

1. Calls `NtReadFile` with length `min(read_size, file_size) = min(0xFFFFFFFC, 606) = 606`.
2. Writes 606 bytes of attacker-controlled marker file data into the 94-byte `SystemBuffer` (512-byte overflow past the allocation).
3. Appends a 4-byte checksum at `SystemBuffer + 606`.
4. Copies the first 4 bytes back to user output (`OOB!`).

This is a controllable linear kernel pool OOB write. On the test run `DeviceIoControl` returned success and the proof bytes were `4f 4f 42 21` (`"OOB!"`), with no immediate bugcheck.

### Root cause / fix

Use non-overflowing arithmetic and compare against the output capacity:

```c
if (OutputBufferLength < 4) return STATUS_BUFFER_TOO_SMALL;
if (read_size > OutputBufferLength - 4) return STATUS_BUFFER_TOO_SMALL;
```

Also cap the `NtReadFile` request to `min(read_size, OutputBufferLength - 4)` or size the pool allocation for the actual file bytes (and account for the trailing checksum).

---

## 6. LPE Chain

### Why direct `SetThreadToken` is not enough

The PoC first requested the `winlogon.exe` primary token with `TOKEN_ALL_ACCESS` via `CMD 0x9b` (SID `S-1-5-18`, i.e., SYSTEM). However, the unprivileged caller token lacks:

```
SeImpersonatePrivilege      status 1300 (ERROR_NOT_ALL_ASSIGNED)
SeAssignPrimaryTokenPrivilege
SeIncreaseQuotaPrivilege
```

Without `SeImpersonatePrivilege`, `SetThreadToken` succeeds but Windows silently downgrades the effective thread token from `SecurityImpersonation` (2) to `SecurityIdentification` (1). File/process APIs then fail with `1346 ERROR_BAD_IMPERSONATION_LEVEL`, and `CreateProcessAsUserW` / `CreateProcessWithTokenW` cannot be used.

### Working path: inject a `LoadLibraryW` remote thread into `winlogon.exe`

1. `CMD 0x87` opens `winlogon.exe` (PID found with a ToolHelp snapshot) with `PROCESS_ALL_ACCESS`.
2. `CMD 0x9b` opens its primary token with `TOKEN_ALL_ACCESS` and confirms SID `S-1-5-18`.
3. The PoC writes an embedded 13,824-byte payload DLL to `C:\Users\Public\fairplay_lpe_<pid>.dll`.
4. It resolves `kernel32!LoadLibraryW` inside `winlogon` by walking the remote `PEB -> Ldr -> InMemoryOrderModuleList`, parsing the module export directory, and following any forwarder entry (e.g., `KERNELBASE.LoadLibraryW`).
5. `VirtualAllocEx` allocates the DLL path in `winlogon`; `WriteProcessMemory` copies it.
6. `CreateRemoteThread` starts `LoadLibraryW` with the path pointer. The remote thread uses `winlogon`'s SYSTEM primary token.
7. The payload DLL's `DllMain` starts a worker thread that:
   - runs `cmd.exe /c whoami > C:\Users\Public\fairplay_system_whoami.txt`, producing `nt authority\system`;
   - launches an interactive SYSTEM `cmd.exe` on `WinSta0\Default`.

The `PROCESS_ALL_ACCESS` handle came directly from the gated `CMD 0x87` primitive, so the chain works even as a standard user without `SeImpersonatePrivilege`.

---

## 7. PoC Run Sequence

| Stage | Action |
|---|---|
| 0 | Place built-in GTA:SA 1.0 US HOODLUM slices at VA `0x401200` / `0x8df500`; verify SHA-256 == accepted #1. |
| 1 | `CMD 0x01` version query (`0x1A4`, 420), `CMD 0x7d` ping. |
| 2 | `CMD 0x95` registers current PID in the allowlist. |
| 3 | `CMD 0x7a` resolves `NtCreateFile`, `ExAllocatePoolWithTag`, `PsLookupProcessByProcessId`; confirms gate open and leaks KASLR. |
| 4 | `CMD 0x89` reads `\??\C:\Windows\system32\drivers\etc\hosts` as a sanity check. |
| 4b | `CMD 0x87` + `CMD 0x9b` on `winlogon.exe`, followed by remote-thread DLL injection -> SYSTEM LPE. |
| 5 | Overflowing `CMD 0x89` with marker file (`InputBufferLength=94`, `OutputBufferLength=4`, `read_size=0xFFFFFFFC`); proof bytes `OOB!`. |
---

## 8. Hardening Recommendations

1. **Fix `CMD 0x89` arithmetic:** validate `OutputBufferLength >= 4` and `read_size <= OutputBufferLength - 4`; ensure the system-buffer allocation covers `file_size + 4` or cap the read.
2. **Do not rely on self-inspection of caller memory at fixed VAs for authentication:** a process can map arbitrary bytes there. Tie the allowlist to a verifiable process identity/image (e.g., signed image path, kernel-side validation).
3. **Restrict device access:** device ACL should not let every local user open `\\.\FairplayKD0` if gated commands expose kernel read, process handles, and tokens.
4. **Constrain `CMD 0x87` / `CMD 0x9b`:** kernel-mode `ObOpenObjectByPointer` bypasses user token DACL checks; validate the caller (e.g., PID allowlist / process path) and cap returned access masks.
5. **Consider the process-ID allowlist itself:** PIDs are reusable; verify the process object or handle identity where possible.

---

## 9. Notes

- The PoC demonstrates a genuine memory-corruption bug (the `CMD 0x89` kernel pool OOB write) and separately reaches SYSTEM through the driver's gated process/token handle primitives combined with remote-thread injection into `winlogon.exe`.
- The OOB overflow currently proves an attacker-controlled linear overwrite and survival of the IOCTL. A separate deterministic victim-object spray could turn that overwrite into another standalone write primitive.
- Research/PoC code only; use in a test environment.
