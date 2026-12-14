# Sentinel Web3 Risk Scanner (Anna AI OS)

[![Install on Anna OS](https://img.shields.io/badge/Anna%20OS-Install%20App-10b981?style=for-the-badge&logo=shield&logoColor=white)](https://anna.partners/apps/sentinel-risk-scanner)
[![Validation](https://img.shields.io/badge/anna--app-validate%20--strict%20passed-success)](https://anna.partners)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)

![Sentinel Risk Scanner](assets/cover.png)

Check EVM transactions before you sign them. Sentinel runs inside Anna OS and works on fixed, rule-based checks. No AI model is needed for any of its results; Anna's model is used only when you press **Explain with AI** or ask the optional assistant.

## What works with no AI
- **Calldata check:** decodes approvals, EIP-2612 permits, Permit2 approvals and transfers, `setApprovalForAll`, swaps and batch calls. Flags unlimited approvals, operator approvals and unknown functions.
- **Intent check:** compare what you say you're doing (for example "claim an airdrop") with what the call actually does, and flag a mismatch such as an approval hidden behind a claim.
- **Capped approval:** enter the amount you want to approve and the token's decimals, and Sentinel builds `approve(spender, amount)` calldata to use instead of an unlimited one.
- **Token contract check:** reads a token's code from a public RPC (Base, Optimism, Arbitrum, Ethereum), or from bytecode you paste, and lists owner powers such as mint, blacklist, pause, fee and trading switches, plus EIP-1967 proxy upgrades and the current owner.
- **Revert decoder:** turns revert bytes into a plain reason: `Error(string)` messages, Solidity panic codes and common custom errors (OpenZeppelin, Uniswap, Permit2).

## Limits
- The token check is static. It does not simulate trades, so it cannot detect sell taxes or honeypots, and it never calls a token safe. Each result lists what was not checked.
- Rule matches are not a guarantee. "No known risk" means no rule matched, not that the contract is safe.
- Live token checks need network access to the public RPC for that chain.

## Optional AI
- **Explain with AI** sends the finished rule-based result to Anna's model for a plain-language summary. It cannot change the verdict.
- The assistant box answers wallet-safety questions with Anna's model. If no model is available, Sentinel says so and every check still works.

## Code standards
Functions stay at 60 lines or fewer with at least two assertions each, and the hot path makes no network calls except the token check's RPC reads.

## Architecture

```
                      +-----------------------------+
                      |      Anna AI OS Desktop     |
                      |        (Host Window)        |
                      +--------------+--------------+
                                     |
                                postMessage
                                     |
                                     v
                      +-----------------------------+
                      |  Static Web Bundle (SPA)    |
                      |   (HTML, no AI required)    |
                      +--------------+--------------+
                                     |
                           Host Dispatcher JSON-RPC
                                     |
                                     v
                      +-----------------------------+
                      |       Executa Plugin        |
                      |  rule engine, offline core  |
                      +-----------------------------+
```

## Verification

```bash
# Run the tests (no network needed)
python3 -m pytest tests/ -v
node tests/check_bundle.cjs

# Validate Anna App schema
anna-app validate
```

## License
MIT License.
