"""Source code scanner — analyze Solidity source for security issues."""

import re
from dataclasses import dataclass


class SourceScanner:
    """Scan Solidity source code for common vulnerability patterns."""

    PATTERNS = [
        {
            "name": "tx.origin Authentication",
            "pattern": r"tx\.origin",
            "severity": "high",
            "description": "Using tx.origin for authentication is vulnerable to phishing attacks",
            "fix": "Use msg.sender instead of tx.origin",
        },
        {
            "name": "Floating Pragma",
            "pattern": r"pragma solidity\s*\^",
            "severity": "medium",
            "description": "Floating pragma allows compilation with different compiler versions",
            "fix": "Lock pragma to a specific version",
        },
        {
            "name": "Unprotected Selfdestruct",
            "pattern": r"selfdestruct\(",
            "severity": "critical",
            "description": "selfdestruct can destroy the contract and send funds anywhere",
            "fix": "Add access control or remove selfdestruct",
        },
        {
            "name": "Unchecked Return Value",
            "pattern": r"\.call\{.*\}\(.*\);\s*$",
            "severity": "high",
            "description": "Return value of low-level call not checked",
            "fix": "Check return value: (bool success, ) = addr.call(...); require(success);",
        },
        {
            "name": "Block Timestamp Dependence",
            "pattern": r"block\.timestamp",
            "severity": "medium",
            "description": "Block timestamp can be manipulated by miners within ~15 seconds",
            "fix": "Avoid using block.timestamp for critical logic",
        },
        {
            "name": "Missing Access Control",
            "pattern": r"function\s+\w+\([^)]*\)\s+(?:public|external)",
            "severity": "medium",
            "description": "Public/external function may lack access control",
            "fix": "Add onlyOwner or appropriate modifier",
        },
    ]

    def scan(self, source: str) -> list[dict]:
        """Scan Solidity source for vulnerability patterns."""
        findings = []
        for pattern_info in self.PATTERNS:
            matches = re.finditer(pattern_info["pattern"], source, re.MULTILINE)
            for match in matches:
                line_num = source[: match.start()].count("\n") + 1
                findings.append(
                    {
                        "name": pattern_info["name"],
                        "severity": pattern_info["severity"],
                        "description": pattern_info["description"],
                        "fix": pattern_info["fix"],
                        "line": line_num,
                        "match": match.group()[:100],
                    }
                )
        return findings
