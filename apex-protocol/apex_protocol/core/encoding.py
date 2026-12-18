"""
APEX Protocol - Canonical Encoding and Fixed-Point Conventions

Every value that is hashed, signed, gossiped, or persisted MUST go through
``canonical_bytes`` so that independent implementations agree byte-for-byte.

Conventions
-----------
* ``asset_pair`` is ``(base, quote)`` (e.g. ``("ETH", "USDC")``).
* All amounts are integers in the smallest unit of their asset.
* Prices are integer fixed-point values with ``PRICE_SCALE = 10**18``
  (``price_fp = quote_units_per_base_unit * PRICE_SCALE``).
* BUY intent: ``amount_in`` is quote spent, ``min_amount_out`` is base
  received.  Limit price (fp) = ``amount_in * PRICE_SCALE // min_amount_out``.
* SELL intent: ``amount_in`` is base sold, ``min_amount_out`` is quote
  received.  Limit price (fp) = ceil(``min_amount_out * PRICE_SCALE / amount_in``).
"""

import json
from typing import Any

PRICE_SCALE = 10**18


def canonical_bytes(obj: Any) -> bytes:
    """Deterministic, locale-independent serialization of JSON-compatible data."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")


def parse_canonical(data: bytes) -> Any:
    """Inverse of :func:`canonical_bytes`."""
    return json.loads(data.decode("utf-8"))
