# Return-Oriented Programming (ROP) Gadget Harvesting Engine

## 1. Harvesting Heuristics
- Backward scanning from return opcodes (0xC3 RET, 0xCB RETF).
- Filters sequences up to 5 instructions preceding the return.
- Classifies gadgets by semantic capability (register load, memory write, arithmetic operation).
