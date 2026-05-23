"""Audit Engine — Main orchestrator for smart contract security audits."""

import asyncio
import json
from datetime import datetime
from pathlib import Path

from src.scanners.bytecode_scanner import BytecodeScanner
from src.scanners.source_scanner import SourceScanner
from src.analyzers.vulnerability_analyzer import VulnerabilityAnalyzer


class AuditEngine:
    """
    Smart contract security audit engine.

    Orchestrates bytecode scanning, source analysis, deep vulnerability
    reasoning, and report generation.
    """

    def __init__(self, ai_client, config: dict = None):
        self.ai = ai_client
        self.config = config or {}
        self.bytecode_scanner = BytecodeScanner()
        self.source_scanner = SourceScanner()
        self.analyzer = VulnerabilityAnalyzer(ai_client)
        self.audit_history = []

    async def audit_contract(self, source: str = None, bytecode: str = None, context: dict = None) -> dict:
        """Run a full security audit on a smart contract."""
        start = datetime.now()
        findings = []
        total_tokens = 0

        # Phase 1: Source code analysis
        if source:
            source_findings = self.source_scanner.scan(source)
            findings.extend(
                [{"type": "source", "name": f["name"], "severity": f["severity"],
                  "description": f["description"], "fix": f["fix"], "line": f["line"]}
                 for f in source_findings]
            )

        # Phase 2: Bytecode analysis
        if bytecode:
            bytecode_vulns = self.bytecode_scanner.scan(bytecode)
            findings.extend(
                [{"type": "bytecode", "name": v.name, "severity": v.severity,
                  "description": v.description, "fix": v.recommendation, "line": v.location}
                 for v in bytecode_vulns]
            )

        # Phase 3: Deep AI analysis on critical/high findings
        critical_findings = [f for f in findings if f["severity"] in ("critical", "high")]
        for finding in critical_findings[:5]:
            try:
                result = await self.analyzer.analyze(finding, source or bytecode or "")
                total_tokens += result.tokens_used
                finding["deep_analysis"] = {
                    "confidence": result.confidence,
                    "reasoning_steps": len(result.reasoning_steps),
                }
            except Exception as e:
                finding["deep_analysis_error"] = str(e)

        report = {
            "timestamp": start.isoformat(),
            "duration_ms": int((datetime.now() - start).total_seconds() * 1000),
            "total_findings": len(findings),
            "critical": len([f for f in findings if f["severity"] == "critical"]),
            "high": len([f for f in findings if f["severity"] == "high"]),
            "medium": len([f for f in findings if f["severity"] == "medium"]),
            "low": len([f for f in findings if f["severity"] == "low"]),
            "total_tokens_used": total_tokens,
            "findings": findings,
            "risk_score": self._calculate_risk(findings),
        }

        self.audit_history.append(report)
        return report

    async def audit_repo(self, repo_path: str) -> dict:
        """Audit all Solidity files in a repository."""
        path = Path(repo_path)
        all_reports = []

        for sol_file in path.rglob("*.sol"):
            source = sol_file.read_text(encoding="utf-8", errors="ignore")
            report = await self.audit_contract(source=source, context={"file": str(sol_file)})
            all_reports.append(report)

        return {
            "repo": repo_path,
            "files_audited": len(all_reports),
            "total_findings": sum(r["total_findings"] for r in all_reports),
            "total_tokens": sum(r["total_tokens_used"] for r in all_reports),
            "reports": all_reports,
        }

    async def continuous_audit(self, repo_paths: list, interval: int = 3600):
        """Continuously audit repositories on a schedule."""
        while True:
            for repo in repo_paths:
                yield await self.audit_repo(repo)
            await asyncio.sleep(interval)

    def _calculate_risk(self, findings: list) -> float:
        """Calculate overall risk score from findings."""
        weights = {"critical": 1.0, "high": 0.7, "medium": 0.4, "low": 0.1}
        if not findings:
            return 0.0
        score = sum(weights.get(f["severity"], 0) for f in findings)
        return min(score / len(findings), 1.0)

    def get_summary(self) -> dict:
        """Get summary of all audits performed."""
        if not self.audit_history:
            return {"status": "no_data"}
        return {
            "total_audits": len(self.audit_history),
            "total_tokens": sum(r["total_tokens_used"] for r in self.audit_history),
            "total_findings": sum(r["total_findings"] for r in self.audit_history),
            "critical_findings": sum(r["critical"] for r in self.audit_history),
        }
