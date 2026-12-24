"""Transactions of a Bitcoin or Ethereum address, from public block explorers."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any

from app.enrichers.base import Context, EnricherError, clean, enricher, fetch_json

MAX_COUNTERPARTIES = 40
_ETH = re.compile(r"^0x[0-9a-fA-F]{40}$")
_BTC = re.compile(r"^(?:bc1[0-9a-z]{11,71}|[13][1-9A-HJ-NP-Za-km-z]{25,39})$")


def _link(ctx: Context, seen: dict[str, dict[str, Any]], unit: str) -> None:
    """One relation per counterparty and direction, with the total moved in the recent list."""
    ranked = sorted(seen.items(), key=lambda item: -item[1]["amount"])[:MAX_COUNTERPARTIES]
    for key, move in ranked:
        direction, address = key.split(":", 1)
        ctx.add(
            "crypto",
            address,
            "sent_to" if direction == "out" else "received_from",
            exchanged=f"{move['amount']:.8g} {unit}",
            transactions=move["count"],
            last_seen=move["last"],
            label=move.get("label"),
        )


def _note(seen: dict[str, dict[str, Any]], key: str, amount: float, when: str) -> dict[str, Any]:
    move = seen.setdefault(key, {"amount": 0.0, "count": 0, "last": when})
    move["amount"] += amount
    move["count"] += 1
    move["last"] = max(move["last"], when)
    return move


async def _bitcoin(ctx: Context, address: str) -> None:
    info = await fetch_json(f"https://mempool.space/api/address/{address}")
    chain = info.get("chain_stats") or {}
    received, spent = chain.get("funded_txo_sum") or 0, chain.get("spent_txo_sum") or 0
    ctx.facts.update(
        balance=f"{(received - spent) / 1e8:.8f} BTC", transactions=chain.get("tx_count")
    )
    rows = await fetch_json(f"https://mempool.space/api/address/{address}/txs")
    seen: dict[str, dict[str, Any]] = {}
    for tx in rows:
        stamp = (tx.get("status") or {}).get("block_time")
        when = datetime.fromtimestamp(stamp, UTC).date().isoformat() if stamp else ""
        spent_from = {
            (i.get("prevout") or {}).get("scriptpubkey_address") for i in tx.get("vin") or []
        }
        if address in spent_from:
            for output in tx.get("vout") or []:
                other = output.get("scriptpubkey_address")
                # An output back to an input address is change, not a payment.
                if other and other not in spent_from:
                    _note(seen, f"out:{other}", (output.get("value") or 0) / 1e8, when)
        else:
            mine = (
                sum(
                    o.get("value") or 0
                    for o in tx.get("vout") or []
                    if o.get("scriptpubkey_address") == address
                )
                / 1e8
            )
            for other in {a for a in spent_from if a}:
                _note(seen, f"in:{other}", mine, when)
    _link(ctx, seen, "BTC")
    ctx.headline = f"{len(rows)} most recent transaction(s) read"


async def _ethereum(ctx: Context, address: str) -> None:
    base = f"https://eth.blockscout.com/api/v2/addresses/{address}"
    info = await fetch_json(base, missing_ok=True)
    if info is None:
        ctx.headline = "No activity on Ethereum"
        return
    ctx.facts.update(
        balance=f"{int(info.get('coin_balance') or 0) / 1e18:.6f} ETH",
        contract="yes" if info.get("is_contract") else "no",
        name=clean(info.get("name")),
    )
    body = await fetch_json(f"{base}/transactions", missing_ok=True) or {}
    seen: dict[str, dict[str, Any]] = {}
    rows = body.get("items") or []
    for tx in rows:
        source, target = tx.get("from") or {}, tx.get("to") or {}
        outgoing = str(source.get("hash", "")).lower() == address.lower()
        other = target if outgoing else source
        if not other.get("hash"):
            continue
        move = _note(
            seen,
            f"{'out' if outgoing else 'in'}:{other['hash']}",
            int(tx.get("value") or 0) / 1e18,
            clean(tx.get("timestamp"))[:10],
        )
        move["label"] = clean(other.get("name")) or None
    _link(ctx, seen, "ETH")
    ctx.headline = f"{len(rows)} most recent transaction(s) read"


@enricher(
    "wallet_transactions",
    "Wallet counterparties",
    "Addresses that recently paid or were paid by a Bitcoin or Ethereum address "
    "(mempool.space, Blockscout).",
    kinds={"crypto"},
)
async def wallet_transactions(ctx: Context) -> None:
    address = ctx.value.strip()
    if _ETH.match(address):
        await _ethereum(ctx, address)
    elif _BTC.match(address):
        await _bitcoin(ctx, address)
    else:
        raise EnricherError("only Bitcoin and Ethereum addresses are supported")


@enricher(
    "wallet_nfts",
    "NFTs held by a wallet",
    "Collections of which an Ethereum address holds tokens, 50 at most (Blockscout). "
    "Anyone can send a token to an address: holding one proves nothing.",
    kinds={"crypto"},
)
async def wallet_nfts(ctx: Context) -> None:
    address = ctx.value.strip()
    if not _ETH.match(address):
        raise EnricherError("only Ethereum addresses are supported")
    body = await fetch_json(
        f"https://eth.blockscout.com/api/v2/addresses/{address}/nft/collections", missing_ok=True
    )
    items = (body or {}).get("items") or []
    for item in items[:50]:
        token = item.get("token") or {}
        contract = clean(token.get("address_hash") or token.get("address"))
        ctx.add(
            "nft_collection",
            clean(token.get("name")) or contract,
            "holds_nft",
            contract=contract,
            standard=clean(token.get("type")),
            held=clean(item.get("amount")),
        )
    ctx.headline = f"{len(items)} collection(s)"
