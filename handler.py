#!/usr/bin/env python3
# handler.py
# TikTok Profit Pulse backend logic – 110‑210 lines, stdlib only

import json
import hashlib
import hmac
import re
import datetime
import decimal
import statistics
import urllib.parse
from typing import Dict, Any, Optional

# --------------------------------------------------------------------------- #
# CRC‑16‑CCITT (XModem) – used for simple checksum validation
# --------------------------------------------------------------------------- #
def crc16_ccitt(data: bytes, poly: int = 0x1021, init: int = 0x0000) -> int:
    """Return CRC‑16‑CCITT of data."""
    crc = init
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            crc = (crc << 1) ^ poly if crc & 0x8000 else crc << 1
            crc &= 0xFFFF
    return crc

# --------------------------------------------------------------------------- #
# HMAC helper – used for webhook signature verification and share link signing
# --------------------------------------------------------------------------- #
def hmac_sha256(key: bytes, msg: bytes) -> str:
    """Return hex HMAC‑SHA256."""
    return hmac.new(key, msg, hashlib.sha256).hexdigest()

def verify_webhook_signature(payload: Dict[str, Any], sig_header: str, secret: str) -> bool:
    """Verify TikTok webhook signature (header contains hex digest)."""
    body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
    expected = hmac_sha256(secret.encode(), body)
    return hmac.compare_digest(expected, sig_header)

# --------------------------------------------------------------------------- #
# Domain helpers – profit, CPA, share link
# --------------------------------------------------------------------------- #
def compute_profit(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Calculate net profit and detailed breakdown."""
    aov = decimal.Decimal(str(payload["average_order_value"]))
    orders = decimal.Decimal(str(payload["daily_orders"]))
    subsidy_pct = decimal.Decimal(str(payload["shipping_subsidy_pct"])) / 100
    commission_pct = decimal.Decimal(str(payload["creator_commission_pct"])) / 100
    marketplace_fee_pct = decimal.Decimal("0.15")  # 15% marketplace fee

    revenue = aov * orders
    subsidy = revenue * subsidy_pct
    commission = revenue * commission_pct
    marketplace_fee = revenue * marketplace_fee_pct

    profit = revenue - subsidy - commission - marketplace_fee
    return {
        "revenue": float(revenue),
        "shipping_subsidy": float(subsidy),
        "creator_commission": float(commission),
        "marketplace_fee": float(marketplace_fee),
        "net_profit": float(profit),
        "breakdown": {
            "revenue": float(revenue),
            "subsidy": float(subsidy),
            "commission": float(commission),
            "fee": float(marketplace_fee),
            "profit": float(profit),
        },
    }

def compute_cpa(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Compute CPA and compare to floor."""
    ad_spend = decimal.Decimal(str(payload["daily_ad_spend"]))
    orders = decimal.Decimal(str(payload["daily_orders"]))
    cpa_floor = decimal.Decimal(str(payload["cpa_floor"]))
    cpa = ad_spend / orders if orders else decimal.Decimal("0")
    alert = cpa > cpa_floor
    return {
        "cpa": float(cpa),
        "cpa_floor": float(cpa_floor),
        "alert": alert,
        "status": "ALERT" if alert else "OK",
    }

def generate_share_link(payload: Dict[str, Any], tenant_ctx: Dict[str, Any]) -> Dict[str, Any]:
    """Create a signed shareable link for the dashboard."""
    base = "https://tiktok-profit-pulse.app/share"
    params = {
        "tenant": tenant_ctx.get("tenant_id", "unknown"),
        "timestamp": datetime.datetime.utcnow().isoformat(),
        "payload": json.dumps(payload, separators=(",", ":")),
    }
    query = urllib.parse.urlencode(params)
    secret = tenant_ctx.get("share_secret", "default_secret")
    signature = hmac_sha256(secret.encode(), query.encode())
    url = f"{base}?{query}&sig={signature}"
    return {"share_url": url, "signature": signature}

# --------------------------------------------------------------------------- #
# Optional API client – only instantiated if access_token present
# --------------------------------------------------------------------------- #
class TikTokAPI:
    def __init__(self, token: str):
        self.token = token

    async def sync_order(self, order_id: str) -> Dict[str, Any]:
        import httpx  # optional import
        headers = {"Authorization": f"Bearer {self.token}"}
        async with httpx.AsyncClient() as client:
            resp = await client.get(f"https://business-api.tiktok.com/orders/{order_id}", headers=headers)
            resp.raise_for_status()
            return resp.json()

# --------------------------------------------------------------------------- #
# Main action dispatcher
# --------------------------------------------------------------------------- #
def execute_action(action: str, payload: Dict[str, Any], tenant_ctx: Dict[str, Any]) -> Dict[str, Any]:
    """Dispatch actions and return structured result."""
    if not isinstance(payload, dict):
        raise ValueError("payload must be a dict")
    if action == "calculate_profit":
        result = compute_profit(payload)
        result["action"] = action
        return result
    if action == "set_cpa_alert":
        result = compute_cpa(payload)
        result["action"] = action
        return result
    if action == "generate_share_link":
        result = generate_share_link(payload, tenant_ctx)
        result["action"] = action
        return result
    # Unknown action – return payload unchanged
    return {"action": action, "payload": payload}

# --------------------------------------------------------------------------- #
# Webhook handler
# --------------------------------------------------------------------------- #
def handle_webhook(event_type: str, payload: Dict[str, Any], tenant_ctx: Dict[str, Any]) -> Dict[str, Any]:
    """Process TikTok webhook events and trigger domain logic."""
    # Verify signature if provided
    sig = payload.pop("tiktok_signature", None)
    secret = tenant_ctx.get("webhook_secret")
    if sig and secret and not verify_webhook_signature(payload, sig, secret):
        return {"handled": False, "error": "invalid signature"}

    # Map event types to actions
    mapping = {
        "orders/paid": ("calculate_profit", payload),
        "orders/created": ("calculate_profit", payload),
        "invoice.payment_failed": ("set_cpa_alert", payload),
        "PAYMENT_OVERDUE": ("set_cpa_alert", payload),
    }
    action, data = mapping.get(event_type, (None, payload))

    if action:
        result = execute_action(action, data, tenant_ctx)
    else:
        result = {"action": "noop", "payload": payload}

    return {
        "handled": True,
        "event_type": event_type,
        "result": result,
    }

# --------------------------------------------------------------------------- #
# Example usage (for local testing only)
# --------------------------------------------------------------------------- #
if __name__ == "__main__":
    sample_payload = {
        "average_order_value": 79.99,
        "daily_orders": 45,
        "shipping_subsidy_pct": 12,
        "creator_commission_pct": 8,
        "daily_ad_spend": 350,
        "cpa_floor": 4.5,
        "live_stream_duration_min": 30,
    }
    tenant_ctx = {"tenant_id": "abc123", "share_secret": "s3cr3t"}
    print(json.dumps(execute_action("calculate_profit", sample_payload, tenant_ctx), indent=2))
    print(json.dumps(handle_webhook("orders/paid", sample_payload, tenant_ctx), indent=2))