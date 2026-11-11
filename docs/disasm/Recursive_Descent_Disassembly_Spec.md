# Recursive Descent Disassembly and CFG Construction

## 1. Basic Block Delineation
- Follows execution control flow from entry point.
- Splits instructions at branch targets (conditional jumps, unconditional jumps, function calls).
- Avoids decoding non-executable data embedded in code sections.
