"""CLI interface for Guardian AI Security Patch Agent."""

import argparse
import json
import sys
from pathlib import Path
from guardian.ingestion.repository import RepositoryIngestion
from guardian.scanners.runner import ScannerRunner
from guardian.agents.llm_service import LLMService
from guardian.agents.graph import AgentWorkflow
from guardian.agents.state import AgentWorkflowState
from guardian.validation.approval import ApprovalService
from guardian.validation.gate import DeterministicVerificationGate
from guardian.integrations.reports import ReportGenerator
from guardian.integrations.github import GitHubIntegration


def main():
    parser = argparse.ArgumentParser(
        prog="guardian",
        description="Guardian: AI Security Patch Agent CLI",
    )
    subparsers = parser.add_subparsers(dest="command", help="Commands")

    # scan command
    scan_parser = subparsers.add_parser("scan", help="Scan a repository for security risks")
    scan_parser.add_argument("--repo", required=True, help="Path or URL of the repository")
    scan_parser.add_argument("--base-sha", help="Base commit SHA for differential scanning")
    scan_parser.add_argument("--format", choices=["text", "json", "html"], default="text")
    scan_parser.add_argument("--output", help="Output file path")

    # agent command
    agent_parser = subparsers.add_parser("agent", help="Run LangGraph AI patching agents")
    agent_parser.add_argument("--repo", required=True, help="Path of the repository")
    agent_parser.add_argument("--mock-llm", action="store_true", default=True, help="Use deterministic mock LLM")

    # server command
    server_parser = subparsers.add_parser("server", help="Launch FastAPI server and dashboard")
    server_parser.add_argument("--port", type=int, default=8000)
    server_parser.add_argument("--host", default="0.0.0.0")

    args = parser.parse_args()

    if args.command == "scan":
        ingestor = RepositoryIngestion()
        if args.repo.startswith("http"):
            repo_info = ingestor.ingest_github(args.repo, base_sha=args.base_sha)
        else:
            repo_info = ingestor.ingest_local(args.repo, base_sha=args.base_sha)

        runner = ScannerRunner()
        report = runner.run_scan(repo_info)

        if args.format == "json":
            out_str = ReportGenerator.generate_json_report(report)
        elif args.format == "html":
            out_str = ReportGenerator.generate_html_report(report)
        else:
            out_str = f"Scan Report {report.scan_id}\nVerdict: {report.verdict.value} - {report.verdict_summary}\n"
            for f in report.findings:
                out_str += f"  [{f.severity.value}] {f.package_name or '-'}: {f.cve_id or f.id} (Risk: {f.contextual_risk_score})\n"

        if args.output:
            Path(args.output).write_text(out_str, encoding="utf-8")
            print(f"Report written to {args.output}")
        else:
            print(out_str)

    elif args.command == "agent":
        ingestor = RepositoryIngestion()
        repo_info = ingestor.ingest_local(args.repo)
        runner = ScannerRunner()
        report = runner.run_scan(repo_info)

        llm = LLMService(mock_mode=args.mock_llm)
        workflow = AgentWorkflow(llm_service=llm)
        state = workflow.run(AgentWorkflowState(repo_info=repo_info, findings=report.findings))

        print(f"Agent Workflow Finished: {state.workflow_status}")
        print(f"Cases processed: {len(state.cases)}")
        print(f"Patches generated: {len(state.patches)}")
        for cid, p in state.patches.items():
            print(f"--- Patch for {cid} (SHA: {p.patch_hash[:12]}) ---")
            print(p.diff_content)

    elif args.command == "server":
        import uvicorn
        uvicorn.run("guardian.api.app:app", host=args.host, port=args.port, reload=False)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
