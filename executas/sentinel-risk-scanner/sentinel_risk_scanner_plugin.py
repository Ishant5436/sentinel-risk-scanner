"""
Sentinel Web3 Risk Scanner - Executa Plugin for Anna AI OS

Every check in this plugin is rule-based and runs without an AI model.
The calldata scanner and revert decoder run fully offline. The token check
reads public chain data (contract code and two storage slots) over read-only
JSON-RPC, or works offline when the caller supplies the contract bytecode.

House style (Deterministic Safety Standards):
- All functions <= 60 lines
- Assertion density >= 2 per function
"""

import json
import re
import sys
import urllib.request
from decimal import Decimal, InvalidOperation
from typing import Any, Dict, List, Optional, Tuple

ENGINE_VERSION = "1.2.0"
UNLIMITED_THRESHOLD = 2**250
RPC_TIMEOUT_SECONDS = 6

MANIFEST: Dict[str, Any] = {
    "name": "sentinel-risk-scanner",
    "display_name": "Sentinel Risk Scanner",
    "version": ENGINE_VERSION,
    "description": (
        "Offline pre-signing checks for EVM transactions: calldata decoding, unlimited approval "
        "detection, intent matching, token contract permission checks and revert decoding."
    ),
    "author": "Ishant Panchal",
    "homepage": "https://github.com/Ishant5436/sentinel-risk-scanner",
    "license": "MIT",
    "tags": ["security", "web3", "evm", "scanner", "audit", "offline"],
    "tools": [
        {
            "name": "ping",
            "description": "Health and smoke-test ping probe.",
            "parameters": [],
        },
        {
            "name": "scan_calldata",
            "description": (
                "Rule-based pre-signing check of raw EVM calldata. Flags unlimited approvals, "
                "operator approvals and unknown functions, and compares the call with the user's stated intent."
            ),
            "parameters": [
                {"name": "calldata", "type": "string", "description": "Raw hex calldata payload starting with 0x", "required": True},
                {"name": "to_address", "type": "string", "description": "Destination contract address", "required": True},
                {"name": "value", "type": "string", "description": "Native value in wei (default: 0)", "required": False, "default": "0"},
                {"name": "user_intent", "type": "string", "description": "What the user says they are trying to do, in plain words", "required": False, "default": ""},
                {"name": "approval_amount", "type": "string", "description": "Exact token amount the user plans to spend, in whole tokens (e.g. 500), used to build a capped approval", "required": False, "default": ""},
                {"name": "token_decimals", "type": "integer", "description": "Decimals of the approved token (e.g. 6 for USDC, 18 for most tokens)", "required": False, "default": 18},
            ],
        },
        {
            "name": "audit_token_safety",
            "description": (
                "Check a token contract's code for owner powers such as minting, blacklists, pausing, fee setters, "
                "upgradeability and self-destruct. Reads public chain data, or works offline from supplied bytecode."
            ),
            "parameters": [
                {"name": "token_address", "type": "string", "description": "Token contract address", "required": True},
                {"name": "chain", "type": "string", "description": "base, ethereum, optimism or arbitrum", "required": False, "default": "base"},
                {"name": "bytecode", "type": "string", "description": "Optional runtime bytecode (hex) to check offline instead of reading the chain", "required": False, "default": ""},
            ],
        },
        {
            "name": "explain_revert",
            "description": "Decode raw EVM revert data (Error(string), Panic codes, common custom errors) into a plain explanation.",
            "parameters": [
                {"name": "error_data", "type": "string", "description": "Raw hex return data from the reverted call", "required": True},
            ],
        },
        {
            "name": "get_security_telemetry",
            "description": "Engine status: rule coverage and the number of checks run in this session.",
            "parameters": [],
        },
    ],
    "runtime": {"type": "uv", "min_version": "0.1.0"},
}

KNOWN_SELECTORS: Dict[str, str] = {
    "0xa9059cbb": "transfer(address,uint256)",
    "0x095ea7b3": "approve(address,uint256)",
    "0x23b872dd": "transferFrom(address,address,uint256)",
    "0x39509351": "increaseAllowance(address,uint256)",
    "0xd505accf": "permit(address,address,uint256,uint256,uint8,bytes32,bytes32)",
    "0x87517c45": "approve(address,address,uint160,uint48)",
    "0x30f28b7a": "permitTransferFrom(((address,uint256),uint256,uint256),(address,uint256),address,bytes)",
    "0xa22cb465": "setApprovalForAll(address,bool)",
    "0x42842e0e": "safeTransferFrom(address,address,uint256)",
    "0xb88d4fde": "safeTransferFrom(address,address,uint256,bytes)",
    "0xf242432a": "safeTransferFrom(address,address,uint256,uint256,bytes)",
    "0x70a08231": "balanceOf(address)",
    "0x5c19a95c": "delegate(address)",
    "0xd0e30db0": "deposit()",
    "0x2e1a7d4d": "withdraw(uint256)",
    "0x38ed1739": "swapExactTokensForTokens(uint256,uint256,address[],address,uint256)",
    "0x7ff36ab5": "swapExactETHForTokens(uint256,address[],address,uint256)",
    "0x18cbafe5": "swapExactTokensForETH(uint256,uint256,address[],address,uint256)",
    "0xf305d719": "addLiquidityETH(address,uint256,uint256,uint256,address,uint256)",
    "0x414bf389": "exactInputSingle((address,address,uint24,address,uint256,uint256,uint256,uint160))",
    "0x04e45aaf": "exactInputSingle((address,address,uint24,address,uint256,uint256,uint160))",
    "0xc04b8d59": "exactInput((bytes,address,uint256,uint256,uint256))",
    "0xac9650d8": "multicall(bytes[])",
    "0x5ae401dc": "multicall(uint256,bytes[])",
    "0x3593564c": "execute(bytes,bytes[],uint256)",
    "0x24856bc3": "execute(bytes,bytes[])",
}

SWAP_SELECTORS = {"0x38ed1739", "0x7ff36ab5", "0x18cbafe5", "0x414bf389", "0x04e45aaf", "0xc04b8d59", "0x3593564c", "0x24856bc3"}
TRANSFER_SELECTORS = {"0xa9059cbb", "0x23b872dd", "0x42842e0e", "0xb88d4fde", "0xf242432a", "0x30f28b7a"}
APPROVAL_SELECTORS = {"0x095ea7b3", "0x39509351", "0xd505accf", "0x87517c45", "0xa22cb465"}
BATCH_SELECTORS = {"0xac9650d8", "0x5ae401dc", "0x3593564c", "0x24856bc3"}

PANIC_CODES: Dict[int, str] = {
    0x00: "Generic compiler-inserted panic",
    0x01: "Assertion condition failed (assert)",
    0x11: "Arithmetic underflow or overflow",
    0x12: "Division or modulo by zero",
    0x21: "Invalid enum conversion value",
    0x22: "Storage byte array encoded incorrectly",
    0x31: "Called .pop() on an empty array",
    0x32: "Array access out-of-bounds index",
    0x41: "Resource allocation exceeded available memory",
    0x51: "Called zero-initialized internal function pointer",
}

CUSTOM_ERROR_SELECTORS: Dict[str, Dict[str, str]] = {
    "0x13be252b": {"name": "InsufficientAllowance()", "cause": "Spender allowance is lower than the amount being moved"},
    "0xf4d678b8": {"name": "InsufficientBalance()", "cause": "Account balance is lower than the amount being moved"},
    "0xfb8f41b2": {"name": "ERC20InsufficientAllowance(address,uint256,uint256)", "cause": "OpenZeppelin v5 token: allowance is lower than the amount being moved"},
    "0xe450d38c": {"name": "ERC20InsufficientBalance(address,uint256,uint256)", "cause": "OpenZeppelin v5 token: sender balance is lower than the amount being moved"},
    "0x8199f5f3": {"name": "SlippageExceeded()", "cause": "Price moved past the allowed slippage before the trade executed"},
    "0x39d35496": {"name": "V3TooLittleReceived()", "cause": "Uniswap Universal Router: output was below the minimum you set (slippage)"},
    "0x5bf6f916": {"name": "TransactionDeadlinePassed()", "cause": "Uniswap Universal Router: the transaction was mined after its deadline"},
    "0x1ab7da6b": {"name": "DeadlineExpired()", "cause": "The transaction was mined after its deadline"},
    "0x90b8ec18": {"name": "TransferFailed()", "cause": "An underlying token transfer failed or returned false"},
    "0x82b42900": {"name": "Unauthorized()", "cause": "The caller is not allowed to call this function"},
    "0x118cdaa7": {"name": "OwnableUnauthorizedAccount(address)", "cause": "OpenZeppelin Ownable: only the owner can call this function"},
    "0xd93c0665": {"name": "EnforcedPause()", "cause": "OpenZeppelin Pausable: the contract is paused"},
}

PRIVILEGED_SELECTORS: Dict[str, Dict[str, str]] = {
    "0x40c10f19": {"name": "mint(address,uint256)", "kind": "mint"},
    "0xa0712d68": {"name": "mint(uint256)", "kind": "mint"},
    "0x4e44d956": {"name": "configureMinter(address,uint256)", "kind": "mint"},
    "0xf9f92be4": {"name": "blacklist(address)", "kind": "blacklist"},
    "0x44337ea1": {"name": "addToBlacklist(address)", "kind": "blacklist"},
    "0x153b0d1e": {"name": "setBlacklist(address,bool)", "kind": "blacklist"},
    "0x0ecb93c0": {"name": "addBlackList(address)", "kind": "blacklist"},
    "0xad2bb1b3": {"name": "blockAddress(address)", "kind": "blacklist"},
    "0x8456cb59": {"name": "pause()", "kind": "pause"},
    "0x69fe0e2d": {"name": "setFee(uint256)", "kind": "fee"},
    "0xc4081a4c": {"name": "setTaxFee(uint256)", "kind": "fee"},
    "0x0b78f9c0": {"name": "setFees(uint256,uint256)", "kind": "fee"},
    "0x0cc835a3": {"name": "setBuyFee(uint256)", "kind": "fee"},
    "0x8b4cee08": {"name": "setSellFee(uint256)", "kind": "fee"},
    "0xc647b20e": {"name": "setTaxes(uint256,uint256)", "kind": "fee"},
    "0xec28438a": {"name": "setMaxTxAmount(uint256)", "kind": "trade_limit"},
    "0xea1644d5": {"name": "setMaxWalletSize(uint256)", "kind": "trade_limit"},
    "0x8a8c523c": {"name": "enableTrading()", "kind": "trade_switch"},
    "0xc2e5ec04": {"name": "setTradingEnabled(bool)", "kind": "trade_switch"},
    "0x3659cfe6": {"name": "upgradeTo(address)", "kind": "upgrade"},
    "0x4f1ef286": {"name": "upgradeToAndCall(address,bytes)", "kind": "upgrade"},
    "0x8da5cb5b": {"name": "owner()", "kind": "owner"},
}

PROXY_IMPLEMENTATION_SLOTS: List[str] = [
    "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc",  # EIP-1967
    "0x7050c9e0f4ca769c69bd3a8ef740bc37934f8e2c036e5a723fd8ee048ed3f8c3",  # ZeppelinOS (e.g. USDC FiatTokenProxy)
]

RPC_ENDPOINTS: Dict[str, str] = {
    "base": "https://mainnet.base.org",
    "optimism": "https://mainnet.optimism.io",
    "arbitrum": "https://arb1.arbitrum.io/rpc",
    "ethereum": "https://ethereum-rpc.publicnode.com",
}

KNOWN_TOKENS: Dict[Tuple[str, str], str] = {
    ("base", "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913"): "USDC (Circle): issuer-controlled stablecoin, so minting, blacklisting and upgrades are expected.",
    ("base", "0x4200000000000000000000000000000000000006"): "WETH (OP Stack predeploy).",
    ("optimism", "0x4200000000000000000000000000000000000006"): "WETH (OP Stack predeploy).",
}

SESSION_STATS: Dict[str, int] = {
    "calldata_scans": 0,
    "critical_findings": 0,
    "token_checks": 0,
    "reverts_decoded": 0,
}


def _validate_hex_string(data: str, min_len: int = 2) -> str:
    assert isinstance(data, str), "Data must be a string"
    clean = data.strip().lower()
    if not clean.startswith("0x"):
        clean = "0x" + clean
    assert len(clean) >= min_len, f"Hex string too short: {len(clean)} < {min_len}"
    assert re.match(r"^0x[0-9a-f]*$", clean) is not None, "Invalid hex characters"
    return clean


def _validate_address(addr: str) -> str:
    clean = _validate_hex_string(addr, min_len=42)
    assert len(clean) == 42, f"Invalid address length: {len(clean)}"
    assert clean != "0x" + "0" * 40, "Zero address prohibited"
    return clean


def _word(payload: str, index: int) -> int:
    assert isinstance(payload, str), "payload must be a string"
    assert index >= 0, "word index must be non-negative"
    chunk = payload[index * 64:(index + 1) * 64]
    return int(chunk, 16) if len(chunk) == 64 else -1


def _risk_tags(risks: List[str]) -> set:
    assert isinstance(risks, list), "risks must be a list"
    tags = {r.split(":", 1)[0] for r in risks}
    assert len(tags) <= len(risks), "tags cannot outnumber risks"
    return tags


# --------------------------------------------------------------------------
# Calldata checks
# --------------------------------------------------------------------------

def _classify_approval(selector: str, payload: str) -> Tuple[str, List[str]]:
    assert selector in APPROVAL_SELECTORS, "selector must be an approval selector"
    assert isinstance(payload, str), "payload must be a string"
    risks: List[str] = []
    level = "WARNING"
    if selector in ("0x095ea7b3", "0x39509351"):
        amount = _word(payload, 1)
        if amount >= UNLIMITED_THRESHOLD:
            level = "CRITICAL_RISK"
            risks.append("UNLIMITED_ALLOWANCE_APPROVAL: The spender could move every token of this type you hold, now or later.")
        elif amount == 0 and selector == "0x095ea7b3":
            level = "NO_KNOWN_RISK"
            risks.append("APPROVAL_REVOKE: This sets the allowance to zero, which removes the spender's access.")
        else:
            risks.append("BOUNDED_APPROVAL: The spender can move up to the approved amount. Check it matches what you plan to spend.")
    elif selector == "0xd505accf":
        if _word(payload, 2) >= UNLIMITED_THRESHOLD:
            level = "CRITICAL_RISK"
            risks.append("UNLIMITED_PERMIT: This signed permit grants an unlimited allowance without an on-chain approval step.")
        else:
            risks.append("PERMIT_APPROVAL: This signed permit grants an allowance. Check the spender and amount.")
    elif selector == "0x87517c45":
        if _word(payload, 2) >= 2**159:
            level = "CRITICAL_RISK"
            risks.append("UNLIMITED_PERMIT2_ALLOWANCE: The Permit2 allowance is set to (near) the maximum amount.")
        else:
            risks.append("PERMIT2_ALLOWANCE: Permit2 allowance with an expiry. Check the spender, amount and expiry.")
    elif selector == "0xa22cb465":
        if _word(payload, 1) == 1:
            level = "HIGH_RISK"
            risks.append("OPERATOR_APPROVAL_FOR_ALL: The operator could move every NFT you hold in this collection.")
        else:
            level = "NO_KNOWN_RISK"
            risks.append("OPERATOR_REVOKE: This removes an operator's access to the collection.")
    return level, risks


def _classify_payload(selector: str, payload: str, value_wei: int) -> Tuple[str, List[str]]:
    assert isinstance(selector, str) and len(selector) == 10, "selector must be 4 bytes"
    assert value_wei >= 0, "value must be non-negative"
    if selector in APPROVAL_SELECTORS:
        return _classify_approval(selector, payload)
    if selector not in KNOWN_SELECTORS:
        risks = [f"UNRECOGNIZED_SELECTOR: Function {selector} is not in Sentinel's list of common functions. Check the contract on a block explorer."]
        if value_wei > 0:
            return "HIGH_RISK", risks + ["NATIVE_VALUE_TO_UNKNOWN_FUNCTION: This call also sends native currency to a function Sentinel cannot identify."]
        return "WARNING", risks
    if selector == "0x5c19a95c":
        return "NO_KNOWN_RISK", ["VOTE_DELEGATION: Delegates voting power only. No tokens move. Check the delegate address."]
    if selector in BATCH_SELECTORS:
        return "WARNING", ["BATCHED_CALL: This call bundles several actions. Sentinel does not decode the inner actions."]
    return "NO_KNOWN_RISK", []


def _intent_class(intent_norm: str) -> str:
    assert isinstance(intent_norm, str), "intent must be a string"
    assert intent_norm == intent_norm.lower(), "intent must be lower case"
    if any(k in intent_norm for k in ("claim", "airdrop", "mint", "reward", "free")):
        return "claim"
    if any(k in intent_norm for k in ("swap", "trade", "exchange", "buy", "sell")):
        return "swap"
    if any(k in intent_norm for k in ("revoke", "remove approval")):
        return "revoke"
    if any(k in intent_norm for k in ("transfer", "send", "pay")):
        return "transfer"
    if any(k in intent_norm for k in ("approve", "allow")):
        return "approve"
    return "other"


def analyze_intent_divergence(declared_intent: str, selector: str, calldata: str, to_address: str) -> Dict[str, Any]:
    assert isinstance(declared_intent, str), "declared_intent must be a string"
    assert isinstance(selector, str), "selector must be a string"
    method_name = KNOWN_SELECTORS.get(selector, f"unknown_{selector}")
    intent_norm = declared_intent.strip().lower()
    is_approval = selector in APPROVAL_SELECTORS
    is_swap = selector in SWAP_SELECTORS or selector in BATCH_SELECTORS
    kind = _intent_class(intent_norm) if intent_norm else "none"

    score, verdict = 0, "ALIGNED_INTENT"
    reason = f"The call ({method_name}) fits the stated intent."
    if kind == "none":
        verdict, reason = "NO_INTENT_GIVEN", "No intent was given, so Sentinel only checked the call itself."
    elif kind == "claim" and is_approval:
        score, verdict = 95, "CRITICAL_INTENT_DIVERGENCE"
        reason = "You said you are claiming or minting, but this call grants spending rights. This is the common pattern of wallet-drainer phishing."
    elif kind == "transfer" and is_approval:
        score, verdict = 85, "HIGH_INTENT_DIVERGENCE"
        reason = "You said you are sending tokens, but this call lets someone else spend them instead."
    elif kind == "swap" and is_approval:
        score, verdict = 40, "PRECONDITION_STEP_DIVERGENCE"
        reason = "Swaps often need an approval first. Make sure the amount is capped to the trade size."
    elif kind == "swap" and not is_swap:
        score, verdict = 75, "INTENT_MISMATCH"
        reason = f"You said you are swapping, but this call is {method_name}."
    elif kind == "transfer" and selector not in TRANSFER_SELECTORS and not is_swap:
        score, verdict = 60, "INTENT_MISMATCH"
        reason = f"You said you are sending tokens, but this call is {method_name}."
    elif selector not in KNOWN_SELECTORS:
        score, verdict = 50, "UNVERIFIABLE_INTENT"
        reason = "Sentinel cannot identify this function, so it cannot confirm the call matches your intent."

    assert 0 <= score <= 100, "divergence score must be between 0 and 100"
    return {
        "divergence_score": score,
        "verdict": verdict,
        "declared_intent": declared_intent or "Not given",
        "executed_action": method_name,
        "reasoning": reason,
    }


def correlate_threat_signals(method_name: str, risks: List[str], to_address: str, calldata: str) -> Dict[str, Any]:
    assert isinstance(method_name, str), "method_name must be a string"
    tags = _risk_tags(risks)
    signals: List[Dict[str, str]] = []
    if tags & {"UNLIMITED_ALLOWANCE_APPROVAL", "UNLIMITED_PERMIT", "UNLIMITED_PERMIT2_ALLOWANCE"}:
        signals.append({"signal": "Allowance at or near the maximum value", "layer": "Approval amount", "severity": "CRITICAL"})
    if "OPERATOR_APPROVAL_FOR_ALL" in tags:
        signals.append({"signal": "Operator gets every NFT in the collection", "layer": "Approval scope", "severity": "HIGH"})
    if "UNRECOGNIZED_SELECTOR" in tags:
        signals.append({"signal": "Function not in the known list", "layer": "Function lookup", "severity": "MEDIUM"})
    if "NATIVE_VALUE_TO_UNKNOWN_FUNCTION" in tags:
        signals.append({"signal": "Native value sent to an unknown function", "layer": "Value", "severity": "HIGH"})

    if signals and signals[0]["severity"] == "CRITICAL":
        vector = "Allowance drain"
        chain = "Once signed, the spender can call transferFrom at any time without asking you again."
        blast = "Your whole balance of this token, including tokens you receive later."
    elif "OPERATOR_APPROVAL_FOR_ALL" in tags:
        vector = "Collection-wide NFT approval"
        chain = "The operator can transfer any NFT you hold in this collection without asking you again."
        blast = "Every NFT you hold in this collection."
    elif signals:
        vector = "Unidentified contract call"
        chain = "Sentinel cannot see what this function does, so its effect is unknown."
        blast = "Unknown. Check the contract source before signing."
    else:
        vector = "No known risk pattern"
        chain = "Sentinel's rules found no approval or unknown-function risk in this call."
        blast = "The amounts in the call and the network fee."
    assert len(vector) > 0, "attack vector must not be empty"
    return {"attack_vector": vector, "causal_chain": chain, "blast_radius": blast, "signal_matrix": signals}


def _bounded_amount_raw(approval_amount: str, token_decimals: int) -> Optional[int]:
    assert isinstance(approval_amount, str), "approval_amount must be a string"
    assert isinstance(token_decimals, int), "token_decimals must be an integer"
    if not approval_amount.strip():
        return None
    if not 0 <= token_decimals <= 36:
        raise ValueError("token_decimals must be between 0 and 36")
    try:
        amount = Decimal(approval_amount.strip())
    except InvalidOperation as exc:
        raise ValueError(f"approval_amount is not a number: {approval_amount}") from exc
    raw = amount * (Decimal(10) ** token_decimals)
    if amount <= 0 or raw != raw.to_integral_value():
        raise ValueError("approval_amount must be positive and fit the token's decimals")
    raw_int = int(raw)
    if raw_int >= UNLIMITED_THRESHOLD:
        raise ValueError("approval_amount is too large to be a capped approval")
    return raw_int


def generate_contextual_remediation(method_name: str, calldata: str, risks: List[str], user_intent: str,
                                    approval_amount: str = "", token_decimals: int = 18) -> Dict[str, Any]:
    assert isinstance(calldata, str), "calldata must be a string"
    tags = _risk_tags(risks)
    safe_calldata: Optional[str] = None

    if "UNLIMITED_ALLOWANCE_APPROVAL" in tags and calldata.startswith("0x095ea7b3") and len(calldata) >= 138:
        raw = _bounded_amount_raw(approval_amount, token_decimals)
        steps = ["Reject this request in your wallet."]
        if raw is not None:
            safe_calldata = f"0x095ea7b3{calldata[10:74]}{raw:064x}"
            steps.append(f"Use the capped approval below, which allows exactly {approval_amount.strip()} tokens ({raw} base units).")
        else:
            steps.append("Enter the exact amount you plan to spend and the token's decimals to build a capped approval.")
        steps += ["Check the spender address against the protocol's official docs.", "Revoke the allowance after the trade if you do not need it again."]
        action = "REJECT_UNLIMITED_APPROVAL_USE_BOUNDED"
    elif tags & {"UNLIMITED_PERMIT", "UNLIMITED_PERMIT2_ALLOWANCE"}:
        steps = ["Do not sign this permit.", "Ask the app for a permit capped to your trade amount with a short expiry."]
        action = "REJECT_UNLIMITED_PERMIT"
    elif "OPERATOR_APPROVAL_FOR_ALL" in tags:
        steps = ["Only approve marketplaces you already use and trust.", "Revoke operator access when you no longer need it."]
        action = "CONFIRM_OPERATOR_IS_TRUSTED"
    elif tags & {"UNRECOGNIZED_SELECTOR", "NATIVE_VALUE_TO_UNKNOWN_FUNCTION", "BATCHED_CALL"}:
        steps = ["Look up the contract and function on a block explorer before signing.", "Simulate the transaction in your wallet if it supports it."]
        action = "VERIFY_BEFORE_SIGNING"
    else:
        steps = ["Sentinel's offline rules found no known risk pattern.", "Still check the destination address and amounts in your wallet before you sign."]
        action = "NO_KNOWN_RISK_CHECK_DETAILS"
    assert len(steps) > 0, "steps must not be empty"
    return {"action_summary": action, "safe_calldata": safe_calldata, "remediation_steps": steps}


def _parse_value_wei(value: Any) -> int:
    value_str = str(value if value not in (None, "") else "0").strip()
    assert len(value_str) > 0, "value must not be empty"
    value_wei = int(value_str, 16) if value_str.lower().startswith("0x") else int(value_str)
    assert value_wei >= 0, "value must be non-negative"
    return value_wei


def scan_calldata(calldata: str, to_address: str, value: str = "0", user_intent: str = "",
                  approval_amount: str = "", token_decimals: int = 18) -> Dict[str, Any]:
    c_hex = _validate_hex_string(calldata, min_len=10)
    target = _validate_address(to_address)
    value_wei = _parse_value_wei(value)
    assert len(c_hex) >= 10, "Calldata must include a 4-byte selector"

    selector, payload = c_hex[:10], c_hex[10:]
    method_name = KNOWN_SELECTORS.get(selector, f"unknown_{selector}")
    threat_level, risks = _classify_payload(selector, payload, value_wei)

    findings = {
        "intent_divergence": analyze_intent_divergence(user_intent or "", selector, c_hex, target),
        "threat_correlation": correlate_threat_signals(method_name, risks, target, c_hex),
        "context_remediation": generate_contextual_remediation(method_name, c_hex, risks, user_intent or "",
                                                               approval_amount or "", int(token_decimals)),
    }
    if findings["intent_divergence"]["divergence_score"] >= 80 and threat_level != "CRITICAL_RISK":
        threat_level = "HIGH_RISK"
    SESSION_STATS["calldata_scans"] += 1
    if threat_level == "CRITICAL_RISK":
        SESSION_STATS["critical_findings"] += 1
    return {
        "status": "completed",
        "engine": "offline-rules",
        "target": target,
        "selector": selector,
        "method": method_name,
        "threat_level": threat_level,
        "risks": risks,
        "value_wei": str(value_wei),
        "payload_length_bytes": (len(c_hex) - 2) // 2,
        "rule_findings": findings,
    }


# --------------------------------------------------------------------------
# Token contract checks
# --------------------------------------------------------------------------

def _strip_solidity_metadata(code: bytes) -> bytes:
    assert isinstance(code, bytes), "code must be bytes"
    if len(code) < 4:
        return code
    meta_len = int.from_bytes(code[-2:], "big")
    start = len(code) - 2 - meta_len
    assert start < len(code), "metadata start must be inside the code"
    if 0 < meta_len < len(code) and start >= 0 and 0xa1 <= code[start] <= 0xa5:
        return code[:start]
    return code


def _disassemble(code_hex: str) -> Dict[str, Any]:
    clean = _validate_hex_string(code_hex)
    assert len(clean) % 2 == 0, "bytecode must have an even number of hex digits"
    code = _strip_solidity_metadata(bytes.fromhex(clean[2:]))
    push4: set = set()
    opcodes: set = set()
    i = 0
    while i < len(code):
        op = code[i]
        opcodes.add(op)
        if 0x60 <= op <= 0x7f:
            width = op - 0x5f
            if width == 4 and i + 5 <= len(code):
                push4.add("0x" + code[i + 1:i + 5].hex())
            i += width
        i += 1
    assert i >= len(code), "disassembly must cover the whole code"
    return {"size": len(code), "push4": push4, "opcodes": opcodes}


def _rpc_call(chain: str, method: str, params: List[Any]) -> Any:
    assert chain in RPC_ENDPOINTS, f"unsupported chain: {chain}"
    assert isinstance(params, list), "params must be a list"
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = urllib.request.Request(RPC_ENDPOINTS[chain], data=body,
                                 headers={"Content-Type": "application/json", "User-Agent": "sentinel-risk-scanner/1.2"})
    with urllib.request.urlopen(req, timeout=RPC_TIMEOUT_SECONDS) as resp:
        payload = json.loads(resp.read().decode())
    if "error" in payload:
        raise RuntimeError(f"RPC error: {payload['error']}")
    return payload.get("result")


def _read_implementation(chain: str, address: str) -> Optional[str]:
    assert chain in RPC_ENDPOINTS, f"unsupported chain: {chain}"
    assert address.startswith("0x"), "address must be hex"
    for slot in PROXY_IMPLEMENTATION_SLOTS:
        value = _rpc_call(chain, "eth_getStorageAt", [address, slot, "latest"]) or "0x"
        impl = "0x" + value[-40:] if len(value) >= 42 else ""
        if impl and int(impl, 16) != 0:
            return impl.lower()
    return None


def _read_owner(chain: str, address: str) -> Optional[str]:
    assert chain in RPC_ENDPOINTS, f"unsupported chain: {chain}"
    assert address.startswith("0x"), "address must be hex"
    result = _rpc_call(chain, "eth_call", [{"to": address, "data": "0x8da5cb5b"}, "latest"]) or "0x"
    if len(result) < 66:
        return None
    return ("0x" + result[-40:]).lower()


def _fetch_token_code(chain: str, target: str) -> Dict[str, Any]:
    assert chain in RPC_ENDPOINTS, f"unsupported chain: {chain}"
    assert target.startswith("0x"), "target must be hex"
    code = _rpc_call(chain, "eth_getCode", [target, "latest"]) or "0x"
    fetched: Dict[str, Any] = {"code": code, "implementation": None, "impl_code": "0x", "owner": None}
    if len(code) <= 2:
        return fetched
    impl = _read_implementation(chain, target)
    if impl:
        fetched["implementation"] = impl
        fetched["impl_code"] = _rpc_call(chain, "eth_getCode", [impl, "latest"]) or "0x"
    try:
        fetched["owner"] = _read_owner(chain, target)
    except (RuntimeError, OSError, ValueError):
        fetched["owner"] = None
    return fetched


def _token_flags(kinds: set, opcodes: set, is_proxy: bool) -> List[str]:
    assert isinstance(kinds, set), "kinds must be a set"
    assert isinstance(opcodes, set), "opcodes must be a set"
    flags: List[str] = []
    if 0xff in opcodes:
        flags.append("SELFDESTRUCT: The code contains a self-destruct instruction.")
    if "blacklist" in kinds:
        flags.append("BLACKLIST: An admin can block addresses from moving tokens.")
    if "fee" in kinds:
        flags.append("FEE_SETTER: An admin can change transfer or trade fees.")
    if kinds & {"trade_limit", "trade_switch"}:
        flags.append("TRADE_CONTROLS: An admin can limit or switch off trading.")
    if "mint" in kinds:
        flags.append("MINT: New tokens can be created, which dilutes holders.")
    if "pause" in kinds:
        flags.append("PAUSE: An admin can pause transfers.")
    if is_proxy or "upgrade" in kinds:
        flags.append("UPGRADEABLE: The contract logic can be replaced by an admin.")
    return flags


def _token_findings(analysis: Dict[str, Any], owner: Optional[str], is_proxy: bool) -> Dict[str, Any]:
    assert isinstance(analysis, dict), "analysis must be a dict"
    assert "push4" in analysis, "analysis must include push4 selectors"
    found = [dict(PRIVILEGED_SELECTORS[s], selector=s) for s in sorted(analysis["push4"]) if s in PRIVILEGED_SELECTORS]
    kinds = {f["kind"] for f in found}
    renounced = owner is not None and int(owner, 16) == 0
    flags = _token_flags(kinds, analysis["opcodes"], is_proxy)
    high = bool(kinds & {"blacklist", "fee", "trade_switch"}) or 0xff in analysis["opcodes"]
    level = "HIGH" if high and not renounced else "MEDIUM" if flags else "LOW"
    if renounced:
        flags.append("OWNER_RENOUNCED: owner() returns the zero address, so owner-only functions can no longer be called.")
    return {"privileged_functions": found, "risk_flags": flags, "risk_level": level,
            "owner_renounced": renounced if owner is not None else None}


def _empty_token_report(target: str, chain: str) -> Dict[str, Any]:
    assert target.startswith("0x"), "target must be hex"
    assert chain in RPC_ENDPOINTS, f"unsupported chain: {chain}"
    return {
        "token_address": target, "chain": chain, "checked": False, "source": None,
        "known_token": KNOWN_TOKENS.get((chain, target)), "is_contract": None, "is_proxy": False,
        "implementation": None, "owner": None, "owner_renounced": None, "privileged_functions": [],
        "risk_flags": [], "risk_level": "UNKNOWN", "reason": None,
        "not_checked": ["Buy/sell tax and honeypot behaviour need a live trade simulation, which Sentinel does not run."],
    }


def audit_token_safety(token_address: str, chain: str = "base", bytecode: str = "") -> Dict[str, Any]:
    target = _validate_address(token_address)
    chain_clean = (chain or "base").strip().lower()
    assert chain_clean in RPC_ENDPOINTS, f"unsupported chain: {chain_clean}"
    SESSION_STATS["token_checks"] += 1
    report = _empty_token_report(target, chain_clean)
    if (bytecode or "").strip():
        fetched = {"code": _validate_hex_string(bytecode), "implementation": None, "impl_code": "0x", "owner": None}
        report["source"] = "supplied_bytecode"
    else:
        try:
            fetched = _fetch_token_code(chain_clean, target)
        except (RuntimeError, OSError, ValueError) as exc:
            report["reason"] = f"Could not read {chain_clean} chain data: {exc}"
            return report
        report["source"] = f"public_rpc:{chain_clean}"

    report["checked"] = True
    report["is_contract"] = len(fetched["code"]) > 2
    if not report["is_contract"]:
        report["risk_level"] = "HIGH"
        report["risk_flags"] = [f"NO_CONTRACT: There is no contract code at this address on {chain_clean}."]
        return report
    analysis = _disassemble(fetched["code"])
    if fetched["implementation"]:
        impl = _disassemble(fetched["impl_code"])
        analysis = {"size": analysis["size"] + impl["size"], "push4": analysis["push4"] | impl["push4"],
                    "opcodes": analysis["opcodes"] | impl["opcodes"]}
    report["is_proxy"] = bool(fetched["implementation"])
    report["implementation"] = fetched["implementation"]
    report["owner"] = fetched["owner"]
    report.update(_token_findings(analysis, fetched["owner"], report["is_proxy"]))
    return report


# --------------------------------------------------------------------------
# Revert decoding
# --------------------------------------------------------------------------

def _decode_error_string(e_hex: str) -> Optional[str]:
    assert e_hex.startswith("0x08c379a0"), "must be Error(string) data"
    payload = e_hex[10:]
    assert isinstance(payload, str), "payload must be a string"
    offset = _word(payload, 0)
    if offset < 0 or offset % 32 != 0:
        return None
    length = _word(payload, offset // 32)
    if length < 0 or length > len(payload):
        return None
    start = (offset // 32 + 1) * 64
    data = payload[start:start + length * 2]
    if len(data) != length * 2:
        return None
    return bytes.fromhex(data).decode("utf-8", errors="replace")


def explain_revert(error_data: str) -> Dict[str, Any]:
    e_hex = _validate_hex_string(error_data, min_len=10)
    assert len(e_hex) >= 10, "Error hex must contain a selector"
    selector = e_hex[:10]
    SESSION_STATS["reverts_decoded"] += 1

    if selector == "0x08c379a0":
        message = _decode_error_string(e_hex)
        return {
            "error_type": "RevertString",
            "selector": selector,
            "panic_code": None,
            "description": f'The contract reverted with the message: "{message}"' if message is not None else "Error(string) revert with malformed data.",
            "remediation": "Read the message: it usually names the failed requirement, such as an allowance, balance or deadline.",
        }
    if selector == "0x4e487b71" and len(e_hex) >= 74:
        code = int(e_hex[10:74], 16)
        return {
            "error_type": "SolidityPanic",
            "selector": selector,
            "panic_code": hex(code),
            "description": PANIC_CODES.get(code, f"Unknown Panic code: {hex(code)}"),
            "remediation": "Check the amounts and inputs in the call. Panics usually mean a math or bounds check failed.",
        }
    if selector in CUSTOM_ERROR_SELECTORS:
        info = CUSTOM_ERROR_SELECTORS[selector]
        return {
            "error_type": "CustomSolidityError",
            "selector": selector,
            "panic_code": None,
            "error_name": info["name"],
            "root_cause": info["cause"],
            "description": f'{info["name"]}: {info["cause"]}',
            "remediation": "Adjust the inputs, approvals or timing to meet the contract's requirement, then try again.",
        }
    return {
        "error_type": "UnknownRevert",
        "selector": selector,
        "panic_code": None,
        "description": f"The contract reverted with custom error {selector}, which Sentinel does not recognise.",
        "remediation": "Look up the selector in the contract's verified source or ABI on a block explorer.",
    }


def get_security_telemetry() -> Dict[str, Any]:
    data = {
        "engine_version": ENGINE_VERSION,
        "engine": "offline-rules",
        "ai_required": False,
        "known_function_selectors": len(KNOWN_SELECTORS),
        "known_error_selectors": len(CUSTOM_ERROR_SELECTORS) + 2,
        "panic_codes": len(PANIC_CODES),
        "token_permission_rules": len(PRIVILEGED_SELECTORS),
        "supported_chains": sorted(RPC_ENDPOINTS.keys()),
        "session": dict(SESSION_STATS),
    }
    assert data["known_function_selectors"] > 0, "selector table must not be empty"
    assert len(data["supported_chains"]) >= 4, "missing supported chains"
    return data


# --------------------------------------------------------------------------
# Dispatch
# --------------------------------------------------------------------------

def invoke(method: str, args: dict) -> dict:
    assert isinstance(method, str), "Method name must be a string"
    assert isinstance(args, dict), "Arguments must be a dictionary"
    try:
        if method == "ping":
            return {"success": True, "data": {"pong": True}}
        if method == "scan_calldata":
            res = scan_calldata(
                args.get("calldata", ""),
                args.get("to_address", ""),
                args.get("value", "0"),
                args.get("user_intent", "") or "",
                str(args.get("approval_amount", "") or ""),
                int(args.get("token_decimals", 18) if args.get("token_decimals") not in (None, "") else 18),
            )
            return {"success": True, "data": res}
        if method == "audit_token_safety":
            res = audit_token_safety(args.get("token_address", ""), args.get("chain", "base"), args.get("bytecode", "") or "")
            return {"success": True, "data": res}
        if method == "explain_revert":
            return {"success": True, "data": explain_revert(args.get("error_data", ""))}
        if method == "get_security_telemetry":
            return {"success": True, "data": get_security_telemetry()}
        return {"success": False, "error": f"unknown method: {method}"}
    except Exception as e:
        return {"success": False, "error": str(e)}


def handle_rpc_request(req: Dict[str, Any]) -> Dict[str, Any]:
    assert isinstance(req, dict), "RPC request must be a dictionary"
    req_id = req.get("id")
    method = req.get("method")
    params = req.get("params") or {}
    assert isinstance(params, dict), "RPC params must be a dictionary"

    try:
        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": params.get("protocolVersion", "2.0"),
                    "serverInfo": {"name": "sentinel-risk-scanner", "version": MANIFEST["version"]},
                    "capabilities": {},
                },
            }
        if method == "describe":
            return {"jsonrpc": "2.0", "id": req_id, "result": MANIFEST}
        if method == "health":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"status": "healthy", "version": MANIFEST["version"], "tools_count": len(MANIFEST["tools"])},
            }
        if method == "invoke":
            t = params.get("tool") or params.get("name") or params.get("method") or "scan_calldata"
            a = params.get("arguments") or params.get("args") or params.get("parameters")
            if a is None or not isinstance(a, dict):
                a = {k: v for k, v in params.items() if k not in ("tool", "name", "method", "tool_id", "timeoutMs")}
            return {"jsonrpc": "2.0", "id": req_id, "result": invoke(t, a)}
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"method not found: {method}"}}
    except Exception as exc:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32000, "message": str(exc)}}


def main() -> None:
    for line in sys.stdin:
        clean_line = line.strip()
        if not clean_line:
            continue
        try:
            req = json.loads(clean_line)
            resp = handle_rpc_request(req)
        except Exception as exc:
            resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"parse error: {exc}"}}
        sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
