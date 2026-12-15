# Labelling guide for the two raters

Two people label independently, without talking about the rows, each in their own files (`*.r1.csv` or `*.r2.csv` in
`out/validation/`). Neither opens the `*.key.csv` files or the tool's output before finishing. Do not rename, reorder,
or delete rows. Use `yes` or `no` unless stated otherwise, and write doubts into `comment` instead of guessing.

Before the real sheets, both label the same 20 rows from `config/dev_sites.csv`, compare, and settle misunderstandings.
Those rows are never part of the sample.

## 1. `sites`: is this line a crypto site?

Open `url`, read the function, and follow the callee if its name is not enough.

`is_site` is `yes` if the line contains (part of) a **call expression that performs a cryptographic operation** in
client code: key generation, signing, verification or public-key recovery, aggregation, pairing, commitment or proof
computation, key agreement, encryption, decryption, hashing, or key derivation. The callee must be a function of an
external library or of the client's own cryptographic module (a path that matches `provider_path` in
`config/catalog.yaml`, for example `crypto/` or `bls/`).

| Not a site | Example |
|---|---|
| Accessor or cached value | `tx.hash()`, `block.signature()` |
| Parsing, encoding, comparison, length check | `PublicKey::from_bytes(..)` |
| Streaming update of a hash object | `h.Write(x)`; the constructor is the site, or the finalizing call in C++ |
| Randomness, checksums, hash maps | `rand.Read`, CRC, `HashMap::hash` |
| Declaration, import, comment, string, test code | |
| Call of a higher-level client function that itself contains the operation: the site is inside that function | `verifyHeader(h)`, `signBlock(b)` |

If `is_site` is `no`, leave the other columns empty. Otherwise fill:

- `alg`: names from `config/catalog.yaml`, section `algorithms` (for example `ecdsa-secp256k1`). Several possible
  algorithms are joined with `|`. Use `sig-abstract` if the call works for any scheme and the set cannot be told.
- `role`: the role whose protocol step needs the operation: `tx` (authorization of transactions), `cons` (block, vote,
  committee), `p2p` (peer channel and discovery), `hash` (state, tries, block and transaction digests), `vm`
  (precompiles and natives), `key` (keystores, wallets, derivation). Join with `|` if it serves several, `none` if none.
- `tau` (type leakage): the enclosing function is visible outside its module **and** its signature names a type of one
  concrete algorithm, or a byte array with the fixed length of a classical key or signature (33, 48, 64, 65, 96).
- `delta` (dispatch): the receiver's static type is an interface, trait, or generic parameter that does **not** name
  an algorithm, or a tagged union of schemes. `IEthereumEcdsa` is `no`, because it hides only the library.
  Also `yes` for the arms of a scheme dispatcher: the enclosing function and its type name no algorithm, and the
  function branches into two or more algorithms (for example `AnySignature::verify`).
- `gamma` (runtime choice): the enclosing function or the called client function selects between two or more
  algorithms by a key type, scheme tag, registry, or configuration, or the call itself dispatches to several schemes.
- `omega` (wrapper): the callee is defined in the client's repository and not in an external library.

## 2. `files`: what did the sampling frame miss?

Read each file completely and write the line numbers of **all** crypto sites into `site_lines`, separated by spaces.
Write `none` if there is none.

## 3. `wire`: the wire identifier

Read the given specification, not the code. `iota` is `yes` if the artifact of the role (signature, key, handshake
message, key file) carries an algorithm identifier **and** acceptance of a new identifier is gated by a fork height or
protocol version, or negotiated between the peers. Put the section you relied on into `evidence`. If the final answer
differs from `config/wire.yaml`, correct that file, set `status: confirmed`, and rerun `analyze`.

## 4. `refmodel`: the reference model

For the transaction and the consensus slot of each client write `full`, `partial`, or `none` for each procedure: scheme
identifier inside the key (`setup_id`), address or validator identity commits to it (`address_binds_id`), verification
dispatches on it and checks an activation rule (`verify_dispatch_gated`), key rotation without a new account
(`update`), and acceptance of two schemes at once (`hybrid_verify`). Give a file or specification section as `evidence`.

## 5. `events`, `missed`, `szz`

- `events.is_migration`: `yes` if the commits add, replace, or remove a cryptographic algorithm, or replace the library
  that implements it, in the client's production code. A version bump, a refactoring, or a test change is `no`.
  `kind` is `add`, `replace`, `remove`, or `library`.
- `missed.is_migration`: the same question for a commit that the miner left out.
- `szz.caused_by_event`: `yes` if the fix repairs a fault that the event introduced. `defect_category` is one of
  `consensus`, `encoding`, `gas`, `performance`, `build`, `other`.

## 6. Agreement

When both are done, run `python -m cascan evaluate`, which reports Cohen's kappa for every column. Then discuss every
disagreement and write the agreed rows into `<name>.final.csv` (same columns). Keep `r1` and `r2` unchanged: they are part
of the replication package. Finally run `STAGES=labels bash scripts/run_all.sh`.
