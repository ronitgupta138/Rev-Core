# DWARF5 Debug Line and Symbol Parser Architecture

## 1. Line Number Program
- Decodes the DWARF line number state machine from .debug_line.
- Resolves machine code instruction addresses to source file paths and line numbers.
