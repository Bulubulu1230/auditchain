# AuditChain

**AI-powered smart contract security auditor with deep chain-of-thought reasoning.**

Automated vulnerability detection across EVM-compatible chains and Solana, powered by multi-step AI analysis that constructs real exploit scenarios for every finding.

---

## 🔍 The Problem

Smart contract hacks caused **$1.8B in losses in 2024** alone. Traditional audit tools produce high false-positive rates and miss complex logical vulnerabilities. Manual audits are expensive ($50K-500K), slow (weeks), and still miss critical bugs.

## 💡 The Solution

AuditChain combines static analysis with deep AI reasoning to:
1. **Scan** bytecode and source code for known vulnerability patterns
2. **Analyze** each finding through a 7-step reasoning chain
3. **Construct** concrete exploit scenarios with financial impact estimates
4. **Generate** specific fixes with code examples

## 🏗️ Architecture

```
Smart Contract Input
        │
        ▼
┌───────────────────┐     ┌───────────────────┐
│  Source Scanner    │     │ Bytecode Scanner   │
│  (Pattern Match)  │     │ (Opcode Analysis)  │
└────────┬──────────┘     └────────┬───────────┘
         │                         │
         ▼                         ▼
┌─────────────────────────────────────────────┐
│         Vulnerability Analyzer              │
│    (7-step reasoning chain per finding)     │
│    Step 1: CWE Classification              │
│    Step 2: Exploit Scenario Construction   │
│    Step 3: Financial Impact Assessment     │
│    Step 4: Exploitability Rating           │
│    Step 5: Pattern Propagation Check       │
│    Step 6: Fix Generation with Code        │
│    Step 7: Confidence Scoring              │
└────────────────────┬────────────────────────┘
                     │
                     ▼
┌─────────────────────────────────────────────┐
│              Audit Report                   │
│  Risk Score │ Findings │ Exploits │ Fixes  │
└─────────────────────────────────────────────┘
```

## 📦 Installation

```bash
git clone https://github.com/Bulubulu1230/auditchain.git
cd auditchain
pip install -r requirements.txt
```

## 🚀 Quick Start

```python
import asyncio
from src.engines.audit_engine import AuditEngine
from src.utils.ai_client import AIClient

async def main():
    client = AIClient(api_key="your-api-key")
    engine = AuditEngine(ai_client=client)

    report = await engine.audit_contract(
        source=open("contract.sol").read(),
        context={"chain": "ethereum"},
    )

    print(f"Risk Score: {report['risk_score']:.1%}")
    print(f"Critical: {report['critical']} | High: {report['high']}")
    print(f"Tokens Used: {report['total_tokens_used']:,}")

asyncio.run(main())
```

## 🔗 Supported Chains

- Ethereum — Bytecode ✅ Source ✅
- BSC — Bytecode ✅ Source ✅
- Polygon — Bytecode ✅ Source ✅
- Arbitrum — Bytecode ✅ Source ✅
- Optimism — Bytecode ✅ Source ✅
- Solana — Bytecode ✅ Source ✅
- TON — Bytecode ✅ Source ✅

## 📊 Token Usage

- Source scan: ~5K tokens/file — 100+ files/repo
- Bytecode scan: ~3K tokens/contract — 50+ contracts/day
- Deep analysis: ~200K tokens/vuln — 10+ vulns/audit
- Exploit construction: ~500K tokens/exploit — 3-5 per audit
- **Daily total: ~20M tokens**

## 📁 Project Structure

```
auditchain/
├── src/
│   ├── scanners/
│   │   ├── bytecode_scanner.py    # EVM bytecode analysis
│   │   └── source_scanner.py      # Solidity source analysis
│   ├── analyzers/
│   │   └── vulnerability_analyzer.py  # Deep AI reasoning
│   ├── engines/
│   │   └── audit_engine.py        # Main orchestrator
│   └── utils/
│       └── ai_client.py           # API client
├── config/
│   └── default.yaml
├── examples/
│   └── audit_contract.py
├── requirements.txt
├── setup.py
└── LICENSE
```

## 📄 License

MIT License

---

**Built with 🛡️ AI-Powered Security Analysis**
