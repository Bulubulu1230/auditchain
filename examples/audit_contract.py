"""Example: Audit a smart contract for security vulnerabilities."""

import asyncio
from src.engines.audit_engine import AuditEngine
from src.utils.ai_client import AIClient


CONTRACT = """
pragma solidity ^0.8.0;

contract VulnerableVault {
    mapping(address => uint256) public balances;
    address public owner;

    constructor() { owner = msg.sender; }

    function deposit() public payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw(uint256 amount) public {
        require(balances[msg.sender] >= amount);
        (bool sent, ) = msg.sender.call{value: amount}("");
        require(sent, "Failed to send");
        balances[msg.sender] -= amount;
    }

    function emergencyWithdraw() public {
        selfdestruct(payable(msg.sender));
    }
}
"""


async def main():
    client = AIClient(api_key="your-api-key")
    engine = AuditEngine(ai_client=client)

    report = await engine.audit_contract(source=CONTRACT, context={"chain": "ethereum"})

    print(f"Risk Score: {report['risk_score']:.1%}")
    print(f"Critical: {report['critical']}")
    print(f"High: {report['high']}")
    print(f"Tokens Used: {report['total_tokens_used']:,}")

    await client.close()


if __name__ == "__main__":
    asyncio.run(main())
