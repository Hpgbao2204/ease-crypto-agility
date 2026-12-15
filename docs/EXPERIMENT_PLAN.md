# Experiment plan

Definitions as implemented. The paper uses the same ones; change both together.

## RQ1: where and how is cryptography used?

- **Crypto site.** One call expression (function, file, line, family) that performs a cryptographic operation: key
  generation, signing, verification, aggregation, commitment, key agreement, encryption, decryption, hashing, key
  derivation. Accessors, encodings, checks, streaming updates, and randomness are not sites. A call that can reach
  several algorithms is one site with several algorithms. `sig-abstract` and `hash-abstract` denote an interface that
  fixes no algorithm.
- **Providers.** Client functions in cryptographic paths (`provider_path` in `config/catalog.yaml`) that reach the API
  catalogue. Calls to a provider are sites; calls inside a provider are implementation.
- **Roles.** A site has the roles of its nearest anchors in the call graph; ties are kept.
- **Front-ends.** Go: type-checked SSA with a VTA call graph. Rust, Java, C#, C++: tree-sitter with imports, declared
  receiver types, enum pattern bindings, and the subtype relation.
- **Spread.** Entropy `H` over modules, normalised by `log |M_c|`; `Lambda` counts functions that leak the algorithm.
- **Validation.** The reference is the set of calls that the compiler of each language records. It passes through the same
  inventory code as the calls of the front end, so differences are front-end errors. Precision and recall come from the
  last stable releases of 2024, on which the frozen tool ran once. Details and limits: `docs/VALIDATION.md`.

## RQ2: how agile are the clients?

Attributes are read from the binding context of a site, that is the calling function and the callee it names.

| Attribute | Holds if |
|---|---|
| tau, leak | the calling function is exported and its signature names an algorithm type or a fixed key or signature length |
| delta, dispatch | the static receiver type names no algorithm, or the call is an arm of a scheme dispatcher |
| gamma, selection | the calling function or the callee branches over schemes |
| iota, identifier | the format of this client and role carries an algorithm identifier (`config/wire.yaml`) |
| omega, ownership | the callee is defined in the client |

Levels L0 to L4 follow from the attributes. `A(c, r) = lambda (1 - h) + (1 - lambda) mean(level) / 4`, where `h` is the
share of sites at L0 or L1; lambda = 0.5, with 0, 0.25, 0.75, and 1 as sensitivity.

- **Validation.** `breaktest` deletes the declarations of one algorithm at a time and lets the Go type checker report what no
  longer compiles; sites at L0 and L1 should break, the others should survive. `sensitivity` drops every anchor pattern
  and flips every wire identifier in turn and reports how far the scores move.

## RQ3: what did past migrations cost?

- **Specification events.** Commits whose subject names a specification of `config/events.yaml`, with the commits of
  the branches they merge, split at gaps of 90 days; the cluster with the largest algorithm-related churn is the event.
- **Library events.** Commits that change the set of cryptographic dependencies, split at gaps of 30 days. Version
  bumps are no events. Commits that touch more than 300 source files or import vendored code (git subtree) are left out.
- **Effort.** Duration D, files F, pull requests P, and churn Delta in files whose patch names the algorithm, the
  library, or the specification. Total and test churn are reported separately. Events below 20 lines are dropped.
- **Aftermath.** Reverts R and SZZ-traced defects B_W within 180 days after the last commit.
- **Pre-event snapshot.** The main branch right before the first commit of the event enters it. Go trees from before Go
  modules cannot be loaded and count as failed.
- **Association.** Spearman's rho of `1 - A` on the pre-event snapshot with effort, raw and partial given the number of
  sites, with a bootstrap that resamples clients and Holm's correction.
- **Confirmation.** An event counts if its patches change a cryptographic dependency or a source line that calls an
  operation of the algorithm family.
- **Validation.** Recall of the mining: share of pairs of a client and a specification with `must: true` that have an event.
  Accuracy of the defect tracing: fixes whose commit message names the causing commit or pull request.

## RQ4: what would a post-quantum migration cost?

- **Effort model.** OLS on log churn, fitted only with at least 20 events, judged by leave-one-client-out error against
  the median of the training events. Without skill, only the distribution of past events is reported.
- **Resource model.** Scenarios per chain (key in the transaction or registered; witness discount or none; 16 or 40 gas
  per byte), verification gas scaled by measured time, block samples with bootstrap intervals, share of the slot.
- **Benchmark.** 10,000 runs per operation on one pinned core; median and interquartile range.

## Machine time

The slowest stage is `pre`, which analyses one snapshot per event. `docs/RUN.md` describes how to resume it. After the
first run, `out/logs/timing.tsv` holds the wall time and the peak memory of every step.
