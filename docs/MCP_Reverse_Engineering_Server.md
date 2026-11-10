# Model Context Protocol (MCP) Reverse Engineering Tool Schema

## 1. Architecture
Exposes Rev-Core analysis engines directly to autonomous LLM security researchers via MCP JSON-RPC 2.0 stdio streams:

## 2. Tool Definitions
- `rev_inspect_headers`:
  - **Inputs:** `file_path` (string)
  - **Outputs:** Binary format (ELF, PE, Mach-O), architecture, compiler flags, and ASLR/DEP mitigation status.
- `rev_disassemble_range`:
  - **Inputs:** `file_path` (string), `start_offset` (integer), `byte_length` (integer)
  - **Outputs:** Formatted instruction mnemonic sequence, operand addresses, and control-flow jumps.
