# PE/COFF Optional Header and Import Address Table (IAT) Resolution

## 1. PE Signature and Optional Header
- Navigates MS-DOS stub offset at `0x3C` (`e_lfanew`) to locate PE signature `0x00004550` ("PE\0\0").
- Identifies magic signature `0x020B` (PE32+ / 64-bit executable format).
- Locates Data Directory entry index 1 (`IMAGE_DIRECTORY_ENTRY_IMPORT`).

## 2. Import Address Table Resolution Algorithm
- Traverses array of `IMAGE_IMPORT_DESCRIPTOR` structures until null descriptor.
- Resolves DLL name RVA to string (e.g. `KERNEL32.dll`, `USER32.dll`).
- Iterates through OriginalFirstThunk (Import Lookup Table) to extract imported function names and ordinal numbers.
