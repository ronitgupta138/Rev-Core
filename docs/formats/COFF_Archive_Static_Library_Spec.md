# Static Archive Format (ar / COFF Archive) Parser

## 1. Archive Header
- Magic bytes: !<arch>\n.
- 60-byte fixed member headers containing file name, timestamp, owner, group, file mode, and size.
