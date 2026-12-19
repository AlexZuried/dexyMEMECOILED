# ADR 0004: VCG auction for batch execution rights

- Status: Accepted (interface in `solver/competition/vcg.py`; weighted-scoring
  path retained for backward compatibility)
- Context: fixed scoring weights and variance-based cartel detection are
  tunable and punish honest price convergence.
- Decision: solvers bid claimed trader surplus and fee; winner maximizes net
  surplus and pays the second-best net surplus. Rotation among near-ties uses
  epoch surplus history + win counts, not `batch_id % n`.
- Consequences: truthful bidding is dominant; thin markets refuse to clear
  below `min_solvers`; surplus-share anomaly is observation-only.
