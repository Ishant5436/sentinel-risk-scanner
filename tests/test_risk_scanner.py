import os
import sys

import pytest

# Add executa directory to path for direct import
plugin_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "../executas/sentinel-risk-scanner"))
if plugin_dir not in sys.path:
    sys.path.insert(0, plugin_dir)

from sentinel_risk_scanner_plugin import (  # noqa: E402
    MANIFEST,
    audit_token_safety,
    explain_revert,
    get_security_telemetry,
    handle_rpc_request,
    invoke,
    scan_calldata,
)

SPENDER = "0000000000000000000000001111111111111111111111111111111111111111"
MAX_UINT256 = "f" * 64
WETH_BASE = "0x4200000000000000000000000000000000000006"
USDC_BASE = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913"
UNLIMITED_APPROVE = f"0x095ea7b3{SPENDER}{MAX_UINT256}"


def test_ping():
    res = invoke("ping", {})
    assert res["success"] is True
    assert res["data"]["pong"] is True


def test_scan_calldata_unlimited_allowance():
    res = scan_calldata(UNLIMITED_APPROVE, WETH_BASE)
    assert res["status"] == "completed"
    assert res["engine"] == "offline-rules"
    assert res["selector"] == "0x095ea7b3"
    assert res["method"] == "approve(address,uint256)"
    assert res["threat_level"] == "CRITICAL_RISK"
    assert any("UNLIMITED_ALLOWANCE_APPROVAL" in r for r in res["risks"])


def test_scan_calldata_bounded_and_revoke():
    bounded = f"0x095ea7b3{SPENDER}{500 * 10**6:064x}"
    res = scan_calldata(bounded, USDC_BASE)
    assert res["threat_level"] == "WARNING"
    assert any(r.startswith("BOUNDED_APPROVAL") for r in res["risks"])

    revoke = f"0x095ea7b3{SPENDER}{0:064x}"
    res = scan_calldata(revoke, USDC_BASE)
    assert res["threat_level"] == "NO_KNOWN_RISK"
    assert any(r.startswith("APPROVAL_REVOKE") for r in res["risks"])


def test_scan_calldata_plain_transfer():
    recipient = "0000000000000000000000002222222222222222222222222222222222222222"
    amount = "0000000000000000000000000000000000000000000000000de0b6b3a7640000"
    res = scan_calldata(f"0xa9059cbb{recipient}{amount}", USDC_BASE)
    assert res["method"] == "transfer(address,uint256)"
    assert res["threat_level"] == "NO_KNOWN_RISK"
    assert res["risks"] == []


def test_scan_calldata_permit_and_operator():
    owner = "000000000000000000000000" + "3" * 40
    permit = "0xd505accf" + owner + SPENDER + MAX_UINT256 + "0" * 64 * 4
    res = scan_calldata(permit, USDC_BASE)
    assert res["threat_level"] == "CRITICAL_RISK"
    assert any(r.startswith("UNLIMITED_PERMIT") for r in res["risks"])

    approve_all = f"0xa22cb465{SPENDER}{1:064x}"
    res = scan_calldata(approve_all, WETH_BASE)
    assert res["threat_level"] == "HIGH_RISK"
    assert res["rule_findings"]["context_remediation"]["action_summary"] == "CONFIRM_OPERATOR_IS_TRUSTED"


def test_scan_calldata_unknown_selector_with_value():
    res = scan_calldata("0xdeadbeef", WETH_BASE, value="0x2386f26fc10000")
    assert res["value_wei"] == str(10**16)
    assert res["threat_level"] == "HIGH_RISK"
    assert any(r.startswith("NATIVE_VALUE_TO_UNKNOWN_FUNCTION") for r in res["risks"])


def test_scan_calldata_vote_delegation_is_not_delegatecall():
    res = scan_calldata(f"0x5c19a95c{SPENDER}", WETH_BASE)
    assert res["method"] == "delegate(address)"
    assert res["threat_level"] == "NO_KNOWN_RISK"
    assert any(r.startswith("VOTE_DELEGATION") for r in res["risks"])


def test_intent_divergence_phishing_claim():
    res = scan_calldata(UNLIMITED_APPROVE, WETH_BASE, user_intent="Claim Community Airdrop & Rewards")
    findings = res["rule_findings"]
    div = findings["intent_divergence"]
    assert div["verdict"] == "CRITICAL_INTENT_DIVERGENCE"
    assert div["divergence_score"] >= 90

    corr = findings["threat_correlation"]
    assert corr["attack_vector"] == "Allowance drain"
    assert len(corr["signal_matrix"]) >= 1

    remed = findings["context_remediation"]
    assert remed["action_summary"] == "REJECT_UNLIMITED_APPROVAL_USE_BOUNDED"
    assert remed["safe_calldata"] is None
    assert len(remed["remediation_steps"]) >= 2


def test_intent_transfer_but_approval_raises_level():
    bounded = f"0x095ea7b3{SPENDER}{10**6:064x}"
    res = scan_calldata(bounded, USDC_BASE, user_intent="Send 1 USDC to my friend")
    assert res["rule_findings"]["intent_divergence"]["verdict"] == "HIGH_INTENT_DIVERGENCE"
    assert res["threat_level"] == "HIGH_RISK"


def test_intent_aligned_swap():
    calldata = "0x414bf389" + "0" * 64 + "1" * 64
    res = scan_calldata(calldata, "0x2626664c2603336E57B271c5C0b26F421741e481", user_intent="Swap 500 USDC on Uniswap V3")
    div = res["rule_findings"]["intent_divergence"]
    assert div["verdict"] == "ALIGNED_INTENT"
    assert div["divergence_score"] == 0


def test_intent_precondition_approval():
    res = scan_calldata(UNLIMITED_APPROVE, WETH_BASE, user_intent="Swap 500 USDC on Uniswap")
    div = res["rule_findings"]["intent_divergence"]
    assert div["verdict"] == "PRECONDITION_STEP_DIVERGENCE"
    assert div["divergence_score"] == 40


def test_intent_not_given():
    res = scan_calldata(UNLIMITED_APPROVE, WETH_BASE)
    assert res["rule_findings"]["intent_divergence"]["verdict"] == "NO_INTENT_GIVEN"


def test_capped_approval_uses_user_amount():
    res = scan_calldata(UNLIMITED_APPROVE, USDC_BASE, approval_amount="500", token_decimals=6)
    safe = res["rule_findings"]["context_remediation"]["safe_calldata"]
    assert safe == f"0x095ea7b3{SPENDER}{500 * 10**6:064x}"

    res = scan_calldata(UNLIMITED_APPROVE, WETH_BASE, approval_amount="0.25", token_decimals=18)
    safe = res["rule_findings"]["context_remediation"]["safe_calldata"]
    assert safe.endswith(f"{25 * 10**16:064x}")


def test_capped_approval_rejects_bad_amount():
    out = invoke("scan_calldata", {"calldata": UNLIMITED_APPROVE, "to_address": USDC_BASE,
                                   "approval_amount": "0.0000001", "token_decimals": 6})
    assert out["success"] is False
    assert "decimals" in out["error"]


def test_invoke_passes_user_intent():
    out = invoke("scan_calldata", {"calldata": UNLIMITED_APPROVE, "to_address": WETH_BASE, "user_intent": "claim airdrop"})
    assert out["success"] is True
    assert out["data"]["rule_findings"]["intent_divergence"]["verdict"] == "CRITICAL_INTENT_DIVERGENCE"


def test_explain_revert_panic_overflow():
    res = explain_revert("0x4e487b71" + "0" * 62 + "11")
    assert res["error_type"] == "SolidityPanic"
    assert res["panic_code"] == "0x11"
    assert "Arithmetic underflow or overflow" in res["description"]


def test_explain_revert_custom_allowance():
    res = explain_revert("0x13be252b")
    assert res["error_type"] == "CustomSolidityError"
    assert res["error_name"] == "InsufficientAllowance()"
    assert "allowance is lower" in res["root_cause"]


def test_explain_revert_error_string():
    message = "ERC20: transfer amount exceeds balance".encode().hex()
    length = len(message) // 2
    data = "0x08c379a0" + f"{32:064x}" + f"{length:064x}" + message.ljust(((len(message) + 63) // 64) * 64, "0")
    res = explain_revert(data)
    assert res["error_type"] == "RevertString"
    assert "transfer amount exceeds balance" in res["description"]


def test_explain_revert_unknown():
    res = explain_revert("0x12345678")
    assert res["error_type"] == "UnknownRevert"


def test_audit_token_from_supplied_bytecode():
    # PUSH4 mint, PUSH4 blacklist, PUSH4 pause, SELFDESTRUCT, STOP
    bytecode = "0x" + "6340c10f19" + "63f9f92be4" + "638456cb59" + "ff" + "00"
    res = audit_token_safety("0x" + "ab" * 20, "base", bytecode=bytecode)
    assert res["checked"] is True
    assert res["source"] == "supplied_bytecode"
    assert res["is_contract"] is True
    assert res["risk_level"] == "HIGH"
    kinds = {f["kind"] for f in res["privileged_functions"]}
    assert {"mint", "blacklist", "pause"} <= kinds
    flags = " ".join(res["risk_flags"])
    assert "SELFDESTRUCT" in flags and "BLACKLIST" in flags
    assert res["not_checked"], "honeypot behaviour must be reported as not checked"


def test_audit_token_ignores_push_data_and_clean_code():
    # PUSH5 whose data contains the mint selector must not be counted
    bytecode = "0x" + "6440c10f1900" + "00"
    res = audit_token_safety("0x" + "cd" * 20, "ethereum", bytecode=bytecode)
    assert res["privileged_functions"] == []
    assert res["risk_level"] == "LOW"


def test_audit_token_unreachable_rpc_reports_unknown(monkeypatch):
    import sentinel_risk_scanner_plugin as plugin

    def fail(*_args, **_kwargs):
        raise OSError("network down")

    monkeypatch.setattr(plugin, "_rpc_call", fail)
    res = audit_token_safety(USDC_BASE, "base")
    assert res["checked"] is False
    assert res["risk_level"] == "UNKNOWN"
    assert "network down" in res["reason"]
    assert res["known_token"] is not None


def test_audit_token_no_contract(monkeypatch):
    import sentinel_risk_scanner_plugin as plugin
    monkeypatch.setattr(plugin, "_rpc_call", lambda chain, method, params: "0x")
    res = audit_token_safety("0x" + "ef" * 20, "base")
    assert res["is_contract"] is False
    assert res["risk_level"] == "HIGH"


def test_get_security_telemetry_is_real():
    before = get_security_telemetry()["session"]["calldata_scans"]
    scan_calldata(UNLIMITED_APPROVE, WETH_BASE)
    res = get_security_telemetry()
    assert res["engine_version"] == "1.2.0"
    assert res["ai_required"] is False
    assert res["session"]["calldata_scans"] == before + 1
    assert "base" in res["supported_chains"]


def test_invoke_dispatcher_envelope():
    res = invoke("get_security_telemetry", {})
    assert res["success"] is True
    assert "engine_version" in res["data"]
    assert invoke("nope", {})["success"] is False


def test_manifest_schema_compliance():
    assert MANIFEST["display_name"] == "Sentinel Risk Scanner"
    assert MANIFEST["version"] == "1.2.0"
    assert "ai-reasoning" not in MANIFEST["tags"]
    for tool in MANIFEST["tools"]:
        assert "name" in tool and "description" in tool
        assert isinstance(tool["parameters"], list)
        for p in tool["parameters"]:
            assert {"name", "type", "description", "required"} <= set(p)


def test_executa_manifest_matches_code():
    import json
    path = os.path.join(plugin_dir, "manifest.json")
    with open(path, encoding="utf-8") as fh:
        on_disk = json.load(fh)
    assert on_disk == MANIFEST


def test_protocol_dispatcher_methods():
    init_res = handle_rpc_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2.0"}})
    assert init_res["result"]["protocolVersion"] == "2.0"
    assert init_res["result"]["serverInfo"]["name"] == "sentinel-risk-scanner"
    assert init_res["result"]["serverInfo"]["version"] == "1.2.0"

    desc_res = handle_rpc_request({"jsonrpc": "2.0", "id": 2, "method": "describe", "params": {}})
    assert desc_res["result"]["display_name"] == "Sentinel Risk Scanner"

    inv = handle_rpc_request({"jsonrpc": "2.0", "id": 3, "method": "invoke",
                              "params": {"tool": "explain_revert", "arguments": {"error_data": "0x13be252b"}}})
    assert inv["result"]["success"] is True


def _run_plugin_stdio(lines):
    """Runs the plugin as Anna does: JSON-RPC lines on stdin, one reply per line."""
    import json
    import subprocess
    plugin = os.path.join(plugin_dir, "sentinel_risk_scanner_plugin.py")
    assert os.path.exists(plugin), "plugin file must exist"
    proc = subprocess.run([sys.executable, "-I", str(plugin)], input="\n".join(json.dumps(x) for x in lines) + "\n",
                          capture_output=True, text=True, timeout=20)
    replies = [json.loads(l) for l in proc.stdout.splitlines() if l.strip()]
    assert len(replies) == len(lines), proc.stderr
    return replies


def test_stdio_describe_handshake():
    replies = _run_plugin_stdio([
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "describe"},
        {"jsonrpc": "2.0", "id": 3, "method": "health"},
        {"jsonrpc": "2.0", "id": 4, "method": "invoke", "params": {"tool": "ping", "arguments": {}}},
    ])
    describe = replies[1]["result"]
    assert describe["version"] == "1.2.0"
    assert {t["name"] for t in describe["tools"]} >= {"scan_calldata", "audit_token_safety", "explain_revert"}
    assert replies[2]["result"]["status"] == "healthy"
    assert replies[3]["result"] == {"success": True, "data": {"pong": True}}
