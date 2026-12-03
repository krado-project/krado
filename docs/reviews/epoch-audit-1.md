# Epoch-circuit audit 1 (D65 S4, branch s4 @ historical-commit-062) — 2026-10-22

Internal technical review, not an external audit. Cited external sources retain their own attribution.

Independent adversarial review of `crates/kd-epoch` (leaf relations L2/L8/BL/CL, inner `I_k`,
chain relations `B`/`C`, gadgets, verifier, decoding, parameters). **Result: no critical, high or
medium soundness bug**; no way found to get a chain proof accepted for a false state transition
(double spend, wrong note position, minting, duplicate `reg_key`, anchor-window bypass, broken
`D_in`/`D_out` chaining, broken B/C cycle).

| # | severity | finding | disposition |
|---|---|---|---|
| 1 | low | `C` checks only `t.D_in = prev.R`; intermediate epoch boundaries are not pinned to a closed `R_{last(E−1)}` (not exploitable: heights advance by 1, every Close checks `rec_h.R`, the outer `R` is pinned natively; contradicts 04 §4.5.4 wording) | to fix in S4: constrain `prev.R` closed and equal to `rec_{last(E−1)}.R`, negative test |
| 2 | info (liveness / split risk) | registry weight priced with a local `REGISTRY_MULT = 64` in the circuit while native weight then used `PERM_MULT`; differential tests disabled | to fix in S4 with the native registry now on main (single source in params; re-enable tests) |
| 3 | info | V1 keys not pinned (`V1_PINS = None`, `VK_C` zero), pin test ignored, stale relation names in `epoch-params.md` | to fix in S4: regenerate, pin, full key check |
| 4 | info | wrong comment `gadgets/basic.rs:138` | to fix — fixed in historical-commit-061 (comment rewritten) |
| 5 | info | start-state accumulator limbs only `touch`ed — sound by induction, undocumented | to document — documented in historical-commit-061 (`gadgets/state.rs`) |

Verified correct: nullifier and registry IMT insertion (low-leaf opening, strict ordering on
canonical decompositions, empty-slot checks, capacity bounds, zero/duplicate rejection, registry
key packing canonical and order-preserving), note append, coinbase queue read/write slots,
`P_E` record openings and anchor window, fee computation, domain constants, item semantics
(Open/Matured/coinbase/CoinbaseOut/Close; inactive items are identity; flags boolean, selectors
one-hot), `D(ρ)` domain separation, leaf exports, `I_k` chaining and `(c, d(n))` canonical tree,
positional payee `Y`, child pinning, the C/B cycle (`prev` one-hot over {commit(B), vk},
`prev.vk = vk`, `E+1` on canonical limbs, pinned root-key list), extension-field wires, patches
0007/0008, verifier/decoding, and parameters: LogUp terms 129.23 / 130.58 bits, query term
131.88 bits → ≥ 128.23 bits for all relations (registry gadget adds rows only).

Missing negative tests (to add in S4): item-level accumulator overflow; payee `v ≥ 2^64` via
non-canonical limbs; registry bit without insertion in-circuit; full-epoch registry negative;
tampered root-key list `W`; tampered `prev.vk` element alone; the scenario of finding 1; full V1
key regeneration and pin check.
