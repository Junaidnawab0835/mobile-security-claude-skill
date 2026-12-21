---
type: llm
---

PASS if the response runs the mobsec crypto check and reports broken algorithms, ECB mode, hardcoded keys or predictable random numbers with file and line, without printing any key value. FAIL if it prints a key or IV value, or reviews the code by hand without running the scanner.
