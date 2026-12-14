import json
import hmac
import hashlib
import urllib.parse
import datetime
import pytest

from handler import (
    execute_action,
    handle_webhook,
    compute_profit,
    compute_cpa,
    generate_share_link,
    verify_webhook_signature,
)


# Helper to compute expected profit values
def expected_profit(aov, orders, subsidy_pct, commission_pct):
    revenue = aov * orders
    subsidy = revenue * subsidy_pct
    commission = revenue * commission_pct
    marketplace_fee = revenue * 0.15
    net_profit = revenue - subsidy - commission - marketplace_fee
    return {
        "revenue": revenue,
        "shipping_subsidy": subsidy,
        "creator_commission": commission,
        "marketplace_fee": marketplace_fee,
        "net_profit": net_profit,
        "breakdown": {
            "revenue": revenue,
            "subsidy": subsidy,
            "commission": commission,
            "fee": marketplace_fee,
            "profit": net_profit,
        },
    }


def test_calculate_profit_default_payload():
    payload = {
        "average_order_value": 79.99,
        "daily_orders": 45,
        "shipping_subsidy_pct": 12,
        "creator_commission_pct": 8,
        "daily_ad_spend": 350,
        "cpa_floor": 4.5,
        "live_stream_duration_min": 30,
    }
    tenant_ctx = {"tenant_id": "abc123", "share_secret": "s3cr3t"}
    result = execute_action("calculate_profit", payload, tenant_ctx)

    # Basic structure
    assert result["action"] == "calculate_profit"
    assert "revenue" in result
    assert "net_profit" in result
    assert "breakdown" in result

    # Expected numeric values
    exp = expected_profit(
        aov=79.99,
        orders=45,
        subsidy_pct=0.12,
        commission_pct=0.08,
    )
    for key in ("revenue", "shipping_subsidy", "creator_commission", "marketplace_fee", "net_profit"):
        assert abs(result[key] - exp[key]) < 1e-6

    # Breakdown matches
    for key in exp["breakdown"]:
        assert abs(result["breakdown"][key] - exp["breakdown"][key]) < 1e-6


def test_secondary_actions_edge_cases():
    tenant_ctx = {"tenant_id": "edge", "share_secret": "edge_secret"}

    # 1. calculate_profit with 100% subsidy and 0% commission
    payload_profit = {
        "average_order_value": 100.0,
        "daily_orders": 10,
        "shipping_subsidy_pct": 100,
        "creator_commission_pct": 0,
        "daily_ad_spend": 200,
        "cpa_floor": 5,
    }
    result_profit = execute_action("calculate_profit", payload_profit, tenant_ctx)
    revenue = 100.0 * 10
    subsidy = revenue * 1.0
    commission = 0
    fee = revenue * 0.15
    net = revenue - subsidy - commission - fee
    assert abs(result_profit["net_profit"] - net) < 1e-6
    assert result_profit["net_profit"] < 0  # negative profit due to full subsidy

    # 2. set_cpa_alert with zero orders
    payload_cpa = {
        "daily_ad_spend": 0,
        "daily_orders": 0,
        "cpa_floor": 5,
    }
    result_cpa = execute_action("set_cpa_alert", payload_cpa, tenant_ctx)
    assert result_cpa["cpa"] == 0
    assert result_cpa["alert"] is False
    assert result_cpa["status"] == "OK"

    # 3. generate_share_link with minimal payload
    payload_link = {"foo": "bar"}
    result_link = execute_action("generate_share_link", payload_link, tenant_ctx)
    assert "share_url" in result_link
    assert "signature" in result_link
    # Verify signature matches recomputed value
    parsed = urllib.parse.urlparse(result_link["share_url"])
    query = urllib.parse.parse_qs(parsed.query)
    sig = query.pop("sig")[0]
    # Reconstruct query string without signature
    base_query = urllib.parse.urlencode({k: v[0] for k, v in query.items()})
    expected_sig = hmac.new(
        tenant_ctx["share_secret"].encode(),
        base_query.encode(),
        hashlib.sha256,
    ).hexdigest()
    assert sig == expected_sig


def test_handle_webhook_with_valid_signature():
    tenant_ctx = {
        "tenant_id": "webhook",
        "share_secret": "secret",
        "webhook_secret": "wh_secret",
    }
    payload = {
        "average_order_value": 50,
        "daily_orders": 20,
        "shipping_subsidy_pct": 10,
        "creator_commission_pct": 5,
        "daily_ad_spend": 100,
        "cpa_floor": 3,
    }
    # Compute signature
    body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
    sig = hmac.new(tenant_ctx["webhook_secret"].encode(), body, hashlib.sha256).hexdigest()
    payload["tiktok_signature"] = sig

    response = handle_webhook("orders/paid", payload.copy(), tenant_ctx)
    assert response["handled"] is True
    assert response["event_type"] == "orders/paid"
    assert response["result"]["action"] == "calculate_profit"
    # Profit should be positive
    assert response["result"]["net_profit"] > 0


def test_boundary_and_invalid_inputs():
    tenant_ctx = {"tenant_id": "bad", "share_secret": "bad"}

    # execute_action with non-dict payload
    with pytest.raises(ValueError):
        execute_action("calculate_profit", ["not", "a", "dict"], tenant_ctx)

    # handle_webhook with wrong signature
    payload = {"foo": "bar"}
    payload["tiktok_signature"] = "invalidsig"
    tenant_ctx["webhook_secret"] = "secret"
    resp = handle_webhook("orders/paid", payload.copy(), tenant_ctx)
    assert resp["handled"] is False
    assert resp["error"] == "invalid signature"

    # compute_profit with zero orders
    zero_payload = {
        "average_order_value": 100,
        "daily_orders": 0,
        "shipping_subsidy_pct": 0,
        "creator_commission_pct": 0,
    }
    result_zero = compute_profit(zero_payload)
    assert result_zero["revenue"] == 0
    assert result_zero["net_profit"] == 0
    assert result_zero["breakdown"]["profit"] == 0
    assert result_zero["breakdown"]["fee"] == 0
    assert result_zero["breakdown"]["commission"] == 0
    assert result_zero["breakdown"]["subsidy"] == 0
    assert result_zero["breakdown"]["revenue"] == 0
    assert result_zero["shipping_subsidy"] == 0
    assert result_zero["creator_commission"] == 0
    assert result_zero["marketplace_fee"] == 0
    assert result_zero["net_profit"] == 0
    assert result_zero["action"] == "calculate_profit" if "action" in result_zero else True
    # Ensure no negative values
    for val in result_zero.values():
        if isinstance(val, dict):
            for sub in val.values():
                assert sub >= 0
        else:
            assert val >= 0