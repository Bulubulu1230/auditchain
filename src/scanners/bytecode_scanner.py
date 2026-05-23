"""Bytecode scanner — decompile and analyze EVM bytecode for vulnerabilities."""

import re
from dataclasses import dataclass, field


@dataclass
class Vulnerability:
    name: str
    severity: str  # critical, high, medium, low, info
    description: str
    location: str
    recommendation: str
    cwe_id: str = ""


class BytecodeScanner:
    """Scan EVM bytecode for known vulnerability patterns."""

    KNOWN_PATTERNS = {
        "reentrancy": {
            "opcodes": ["CALL", "SSTORE"],
            "pattern": r"CALL.*SSTORE",
            "severity": "critical",
            "cwe": "CWE-841",
        },
        "unchecked_call": {
            "opcodes": ["CALL", "ISZERO"],
            "pattern": r"CALL(?!.*ISZERO)",
            "severity": "high",
            "cwe": "CWE-252",
        },
        "integer_overflow": {
            "opcodes": ["ADD", "MUL"],
            "pattern": r"(ADD|MUL)(?!.*CHECK)",
            "severity": "high",
            "cwe": "CWE-190",
        },
        "selfdestruct": {
            "opcodes": ["SELFDESTRUCT"],
            "pattern": r"SELFDESTRUCT",
            "severity": "critical",
            "cwe": "CWE-682",
        },
        "delegatecall": {
            "opcodes": ["DELEGATECALL"],
            "pattern": r"DELEGATECALL",
            "severity": "high",
            "cwe": "CWE-829",
        },
    }

    def scan(self, bytecode: str) -> list[Vulnerability]:
        """Scan bytecode for vulnerability patterns."""
        vulnerabilities = []
        opcodes = self._disassemble(bytecode)

        for name, pattern_info in self.KNOWN_PATTERNS.items():
            matches = self._find_pattern(opcodes, pattern_info)
            if matches:
                vulnerabilities.append(
                    Vulnerability(
                        name=name.replace("_", " ").title(),
                        severity=pattern_info["severity"],
                        description=f"Detected {name} vulnerability pattern in bytecode",
                        location=f"Opcode offset: {matches[0]}",
                        recommendation=f"Review and fix {name} vulnerability",
                        cwe_id=pattern_info["cwe"],
                    )
                )
        return vulnerabilities

    def _disassemble(self, bytecode: str) -> list[str]:
        """Simple opcode extraction from hex bytecode."""
        bytecode = bytecode.replace("0x", "")
        opcodes = []
        i = 0
        while i < len(bytecode):
            op = int(bytecode[i : i + 2], 16)
            opcodes.append(f"0x{op:02x}")
            i += 2
        return opcodes

    def _find_pattern(self, opcodes: list, pattern_info: dict) -> list:
        """Find matching opcode patterns."""
        targets = pattern_info["opcodes"]
        matches = []
        for i, op in enumerate(opcodes):
            if any(t.lower() in op.lower() for t in targets):
                matches.append(i)
        return matches
