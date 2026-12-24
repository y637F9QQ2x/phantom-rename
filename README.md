# phantom-rename

Renames a file through undocumented NTFS information classes that do not produce
`FileRenameInformation` (class 10/65) IRPs. Three modes are available, each
using a different kernel dispatch path that minifilter rename callbacks do not
cover.

## Modes

| Mode | Name | Mechanism |
|------|------|-----------|
| 0 | link_delete | `FileLinkInformationEx` (class 72, flags 0x3) + `FileDispositionInformationEx` (class 64, flags 0x3). Creates a POSIX hard link at the destination, then immediately deletes the source name. No rename IRP. |
| 1 | posix_replace | `FileRenameInformationEx` (class 65, flags 0x3). POSIX rename with orphan semantics. Replaced target handles orphaned to `$Extend\$Deleted`. |
| 2 | short_name | `FileShortNameInformation` (class 40). Sets an arbitrary 8.3 short name. Does not enter `IopOpenLinkOrRenameTarget` dispatch. Filter Manager name cache not invalidated. |

## Build

Requires MinGW-w64 cross compiler.

```
make
```

Verify OPSEC properties:

```
make verify
```

## Usage

Arguments: `short:mode` `z:source_path` `z:destination_or_name`

### COFFLoader
```
COFFLoader64.exe go phantom_rename.x64.o 0 C:\path\src.txt C:\path\dst.txt
```

### cli4bofs
```
cli4bofs exec phantom_rename.x64.o 0s C:\path\src.txt C:\path\dst.txt
```

### Cobalt Strike
```
inline-execute phantom_rename.x64.o 0 C:\path\src.txt C:\path\dst.txt
```

Mode 2 (short_name) takes a bare 8.3 name as the third argument instead of a
full path.

## OPSEC Profile

### Syscall discipline
- Indirect syscalls via Hell's Hall (Hell's Gate + Tartarus Gate) SSN resolution
- PEB walk + DJB2 hash module resolution (zero string residue)
- Return-address spoofing trampoline (ntdll RET gadget)

### Artifact properties
- Zero DFR symbols (`NTDLL$`, `KERNEL32$`, etc.)
- Zero sensitive strings (no API names, no DLL names in `.rdata`)
- `objcopy --strip-unneeded` applied

## Telemetry Footprint

### ETW-TI kernel events

| Event | Triggered | Notes |
|-------|-----------|-------|
| `ALLOCVM_REMOTE` | No | No remote memory operations |
| `WRITEVM_REMOTE` | No | No remote memory operations |
| `PROTECTEXECVM` | No | No protection changes |
| `SetContextThread` | No | No thread manipulation |
| `QueueApcThread` | No | No APC usage |
| `MapViewRemote` | No | No section mapping |

### Minifilter IRPs

| Mode | IRPs generated |
|------|---------------|
| 0 (link_delete) | `IRP_MJ_SET_INFORMATION` class 72 (link), class 64 (disposition), `IRP_MJ_CLEANUP`, `IRP_MJ_CLOSE` |
| 1 (posix_replace) | `IRP_MJ_SET_INFORMATION` class 65 (rename ex), `IRP_MJ_CLEANUP`, `IRP_MJ_CLOSE` |
| 2 (short_name) | `IRP_MJ_SET_INFORMATION` class 40 (short name), `IRP_MJ_CLEANUP`, `IRP_MJ_CLOSE` |

No `FileRenameInformation` (class 10/65 with standard flags) IRP is generated
in modes 0 and 2. Mode 1 uses class 65 with POSIX flags (0x3), which many
minifilters do not monitor.

### Kernel callbacks

- `ObRegisterCallbacks`: Not triggered (no process/thread handle creation)
- `PsSetCreateProcessNotifyRoutine`: Not triggered (no process creation)

### Handle access masks

- Mode 0: `DELETE | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE` (0x110100)
- Mode 1: `DELETE | SYNCHRONIZE` (0x110000)
- Mode 2: `DELETE | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE` (0x110100)

### User-mode hook evasion

All NT API calls routed through indirect syscalls (ntdll `syscall;ret` gadget).
Return-address spoofed to ntdll RET gadget.

### Known detection surface

- Mode 0: `FileLinkInformationEx` (class 72) with POSIX flags is uncommon in
  legitimate software. Correlation of class 72 + class 64 on the same handle
  is a potential signature.
- Mode 1: POSIX rename semantics (`$Extend\$Deleted` orphaning) is used by
  some legitimate software (Windows Update, NTFS transactions).
- Mode 2: `FileShortNameInformation` writes are rare in modern software.
  Requires `SE_RESTORE_PRIVILEGE` or admin rights.
- No matching public Sigma rules as of 2026-12.

## Disclaimer

This tool is provided for authorized red-team engagements and security research only. Unauthorized use against systems you do not own or have explicit written permission to test is prohibited. The author assumes no responsibility for misuse or damage caused by this software.

## License

MIT, see [LICENSE](LICENSE).
