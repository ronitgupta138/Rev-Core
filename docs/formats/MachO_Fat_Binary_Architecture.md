# Apple Mach-O Universal / Fat Binary Extraction Architecture

## 1. Fat Header Structure (`fat_header`)
- **Magic Number:** `0xCAFEBABE` (Big-Endian Fat Magic) or `0xBEBAFECA` (Little-Endian).
- **Architecture Count:** `nfat_arch` declares slice count (typically `x86_64` and `arm64`).

## 2. Slice Extraction Protocol
- Iterates `fat_arch` records containing `cputype`, `cpusubtype`, `offset`, `size`, and byte alignment.
- Enables zero-copy mmap slicing of isolated single-architecture binaries for downstream disassembly.
