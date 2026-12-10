# Semantic recovery queue: repeated body in Ubisoft Services — 2026-12-10

## Provenance

Derived from the successful whole-native catalog workflow run **48462275209**, artifact **16361053703** (ZIP SHA-256 `7b66d73745a6cdb9937ebcb37d8693d65cc47e9dfb67f36c4386ccc11b89b2ff`). The catalog summary pins ELF SHA-256 `594adbdea09d2b4328a1fb7e7a4e7f4c192c88777500c1c44b3e03dc5cbd9e52` and baseline artifact `16220482986`.

Exact supported-body key: `9fb52d6e9000768d5b39d1635bc0c286393e4b598343de875bd166905a593a2c`.

## Exact candidate population

| Evidence property | Count |
|---|---:|
| Entries in this exact body group | 428 |
| Entries scoped to `ubiservices` | 422 |
| Other scopes | 6 |
| Generated machine lifts | 428 |
| Native oracle cases recorded | 856 (2 per entry) |
| Exact symbol extents | 428 |
| Symbol size band `le64` | 428 |
| Semantic model absent | 428 |
| Template spelling evidence present | 416 |
| Template spelling evidence absent | 12 |
| Defined symbols | 428 |

The exact address list is retained in the source artifact's `bulk-patterns.tsv` under this body hash; the repository report intentionally does not duplicate that large address field. The catalog's per-address `automation-inventory.tsv` supplies the symbol, extent, dependency and verification fields.

## Interpretation and next implementation step

This is a high-density **semantic** recovery queue: every entry already has a machine lift and two native-oracle cases, but none has a named semantic model. The identical body hash establishes byte-identical accepted instruction bodies under the catalog's hashing rules; it does not establish a common C++ operation, signature, receiver layout, ownership rule, or ABI.

The 422 `ubiservices` entries should be partitioned by exact demangled symbol, signature spelling, class/template identity, direct dependency context and relocation evidence before any adapter is generated. The 6 entries outside that scope must remain separate. A future adapter may reuse a machine-effect implementation only if address-sensitive effects are preserved; semantic promotion remains per-address and requires its own independent native-versus-compiled-C++ checks.

No machine or semantic model was promoted by this queue generation. No type, object layout, method behavior, or ABI fact is inferred from body equality. The queue is not source coverage and does not imply runtime equivalence.
