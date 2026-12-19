"""
APEX Protocol - Observability Monitor (signed alerts)

Watchers do not need to be online for security once clearing receipts are
verifiable; they are a monitoring/insurance layer.  This module turns
clearing results into signed-style alerts: state-root divergence, non-uniform
prices, imbalanced quotes, and solver surplus anomalies.
"""

from dataclasses import dataclass, field
from typing import Dict, List, Optional
import logging

from ...core.clearing.proof import verify_receipt

logger = logging.getLogger("apex.watcher")


@dataclass
class Alert:
    kind: str
    detail: str
    batch_id: Optional[int] = None

    def __str__(self) -> str:
        return f"[{self.kind}] batch={self.batch_id}: {self.detail}"


@dataclass
class WatcherMonitor:
    """Checks receipts and records alerts (observation only)."""
    alerts: List[Alert] = field(default_factory=list)

    def inspect(self, receipt, result, intents_by_id: Dict[int, object],
                expected_state_root: Optional[bytes] = None) -> List[Alert]:
        """Verify a clearing receipt; record and return any alerts."""
        outcome = verify_receipt(receipt, result, intents_by_id, expected_state_root)
        new_alerts = [
            Alert(kind="clearing-invalid", detail=err, batch_id=receipt.batch_id)
            for err in outcome.errors
        ]
        for alert in new_alerts:
            self.alerts.append(alert)
            logger.warning(str(alert))
        return new_alerts

    def inspect_state_root(self, batch_id: int, claimed_root: bytes,
                           computed_root: bytes) -> Optional[Alert]:
        if claimed_root == computed_root:
            return None
        alert = Alert(
            kind="state-root-divergence",
            detail=f"claimed={claimed_root.hex()[:16]} computed={computed_root.hex()[:16]}",
            batch_id=batch_id,
        )
        self.alerts.append(alert)
        logger.warning(str(alert))
        return alert
