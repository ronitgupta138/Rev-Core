# ELF64 Binary Header Decoding & Program Header Traversal

## 1. ELF Header Identification (`Elf64_Ehdr`)
- **Magic Sequence:** 4 bytes `0x7F 'E' 'L' 'F'`.
- **Architecture Validation:** Asserts `e_ident[EI_CLASS] == 2` (ELFCLASS64) and `e_ident[EI_DATA] == 1` (ELFDATA2LSB, Little Endian).
- **Execution Target:** Validates machine architecture `e_machine == 0x3E` (AMD x86-64) or `0xB7` (AArch64).

## 2. Program Header Table (`Elf64_Phdr`)
- Scans `e_phnum` program header entries located at byte offset `e_phoff`.
- Filters for segments with `p_type == PT_LOAD` and `p_flags & PF_X` (Executable flag) to delineate raw executable code pages from read-only data segments.
