# ADR 0007: Netting-first liquidity, pools not required

- Status: Accepted (`core/matching/netting.py`)
- Context: pool/TVL models require bootstrap capital and impose impermanent
  loss; the design goal is clearinghouse capital efficiency with self-custody.
- Decision: default matching is N-party internal crossing; residual exposure
  is the only thing routed externally; `netting_graph` reports per-participant
  deltas and `residual_exposure` reports non-zero asset residuals.
- Consequences: metric becomes netting ratio, not TVL; solvers warehouse the
  residual between clearing and external hedge and price that risk.
