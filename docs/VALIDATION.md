# Validation

No person labels a site, an event, or a defect. Every reference comes from a source that the authors do not control.

| Question | Reference | Command | Result |
|---|---|---|---|
| RQ1: are the crypto sites correct and complete? | calls recorded by the compiler of each language | `cascan oracle` | `results/oracle/summary.json` |
| RQ1: does the catalog know the algorithms? | packages whose publisher declares them as cryptography | `cascan oracle` | `catalog_completeness` in the same file |
| RQ2: do the levels mean what they say? | the Go type checker after an algorithm is deleted | `cascan breaktest` | `out/breaktest/summary.json` |
| RQ2: how much depends on anchors and wire facts? | every anchor dropped, every wire value flipped | `cascan sensitivity` | `out/sensitivity/summary.json` |
| RQ3: are migrations missed? | specifications that the network made mandatory | `cascan mine` | `out/mining/*.coverage.csv` |
| RQ3: is the defect tracing right? | fixes whose message names the causing change | `cascan szz` | `out/oracle/szz.json` |

## Comparison with compilers

The compiler's calls and the calls of the CAScan front end pass through the same `inventory.build`. Two sites match if they
agree on file and algorithm family and lie within 6 lines, or if they lie in the same function and call the same name. The
match is one to one.

| Language | Reference |
|---|---|
| Java | class files of the official release |
| C# | assemblies with portable debug symbols, built from the release tag |
| Go | relocations in the package archives, built without inlining |
| C++ | object files built by clang with `-O0 -g` |
| Rust | SCIP index of rust-analyzer |

### Protocol

1. The pinned releases and the last stable releases of 2025 served development. Errors found there were corrected.
2. The front ends and the catalog were frozen in the commit "Check front ends against compiler output, add break test and
   SZZ check; freeze before the 2024 releases".
3. The frozen tool ran on the last stable releases of 2024 of Besu, Teku, Nethermind, Reth, Bitcoin Core, and go-ethereum.

After step 3, the *reference* was repaired twice, because the 2024 trees did not build with current compilers: Bitcoin Core
needed the old names of its configuration macros (checked sites rose from 98 to 161), and Nethermind an older C# language
version (it had produced no reference at all). Front ends and catalog did not change. The other four results are identical
in both runs.

The first run on the 2025 releases, before any correction, gave (precision/recall): Besu 1.00/0.99, Teku 1.00/0.94, Bitcoin
Core 1.00/0.97, go-ethereum 0.99/0.92 (the missing recall was a naming error of the reference), Nethermind 0.97/0.85, Reth
0.90/0.77.

### Limits

- Lighthouse, Agave, Polkadot SDK, Aptos Core, and Sui have no reference: rust-analyzer needs more memory than the
  machine has. The accuracy for Rust rests on Reth.
- An interface call in Go leaves no symbol in compiled code; such sites are reported as not checked. For Go, the front end
  and the compiler share the type checker.
- Rust calls whose receiver rust-analyzer could not resolve are not checked.
- Both sides share the catalog, hence the separate completeness check. It counts every constructor, parameter object, and
  exception class that no rule covers as missing, so the reported share is a lower bound.
- No compiler knows the role of a call or the meaning of a wire format; only the sensitivity analysis covers these.

### Repeating it

The step needs a C# SDK, clang with the LLVM tools, Go with a C compiler, and rust-analyzer, either on the `PATH` or under
`tools/` (`tools/dotnet`, `tools/llvm/*`, `tools/ra`); Boost and libevent headers under `tools/src`; the release archives of
Besu and Teku as `tools/dl/<client>.zip`; and the older releases listed in `config/clients.yaml` as `data/older/<client>@<year>`.
It has been run on Windows 11 only. `python -m cascan oracle [client ...]` then rewrites `results/oracle/`.
