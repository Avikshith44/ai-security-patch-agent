"""LangGraph workflow construction for Guardian security agents."""

from typing import Dict, Literal
from langgraph.graph import StateGraph, END
from guardian.agents.state import AgentWorkflowState, CaseStatus
from guardian.agents.llm_service import LLMService
from guardian.agents.nodes.lead import lead_node
from guardian.agents.nodes.investigator import investigator_node
from guardian.agents.nodes.verifier import verifier_node
from guardian.agents.nodes.fixer import fixer_node
from guardian.agents.nodes.gatekeeper import gatekeeper_node


def advance_or_finish_node(state: AgentWorkflowState) -> Dict:
    """Advances case index or finishes workflow."""
    logs = list(state.logs)
    next_idx = state.current_case_idx + 1
    if next_idx >= len(state.cases):
        logs.append("All cases processed. Workflow complete.")
        return {
            "current_case_idx": next_idx,
            "workflow_status": "COMPLETED",
            "logs": logs,
        }
    logs.append(f"Advancing to next case index {next_idx}/{len(state.cases)}")
    return {
        "current_case_idx": next_idx,
        "current_evidence": None,
        "current_verification": None,
        "current_patch": None,
        "gatekeeper_result": None,
        "retries_count": 0,
        "logs": logs,
    }


def retry_increment_node(state: AgentWorkflowState) -> Dict:
    logs = list(state.logs)
    new_retries = state.retries_count + 1
    logs.append(f"Retrying case {state.current_case_idx} (attempt {new_retries}/{state.max_retries})")
    return {"retries_count": new_retries, "logs": logs}


class AgentWorkflow:
    """Encapsulates the compiled LangGraph workflow."""

    def __init__(self, llm_service: LLMService):
        self.llm = llm_service
        self.graph = self._build_graph()

    def _build_graph(self):
        builder = StateGraph(AgentWorkflowState)

        # Nodes
        builder.add_node("lead", lead_node)
        builder.add_node("investigator", lambda s: investigator_node(s, self.llm))
        builder.add_node("verifier", lambda s: verifier_node(s, self.llm))
        builder.add_node("fixer", lambda s: fixer_node(s, self.llm))
        builder.add_node("gatekeeper", gatekeeper_node)
        builder.add_node("advance_or_finish", advance_or_finish_node)
        builder.add_node("retry_investigation", retry_increment_node)
        builder.add_node("retry_patch", retry_increment_node)

        # Edges
        builder.set_entry_point("lead")

        # Routing from Lead
        def route_after_lead(state: AgentWorkflowState) -> Literal["investigator", "__end__"]:
            if not state.cases or state.current_case_idx >= len(state.cases):
                return END
            return "investigator"

        builder.add_conditional_edges("lead", route_after_lead, {"investigator": "investigator", END: END})
        builder.add_edge("investigator", "verifier")

        # Routing from Verifier
        def route_after_verifier(
            state: AgentWorkflowState,
        ) -> Literal["fixer", "retry_investigation", "advance_or_finish"]:
            verif = state.current_verification
            if verif and verif.approved_for_fix:
                return "fixer"
            if state.retries_count < state.max_retries:
                return "retry_investigation"
            return "advance_or_finish"

        builder.add_conditional_edges(
            "verifier",
            route_after_verifier,
            {
                "fixer": "fixer",
                "retry_investigation": "retry_investigation",
                "advance_or_finish": "advance_or_finish",
            },
        )
        builder.add_edge("retry_investigation", "investigator")
        builder.add_edge("fixer", "gatekeeper")

        # Routing from Gatekeeper
        def route_after_gatekeeper(
            state: AgentWorkflowState,
        ) -> Literal["advance_or_finish", "retry_patch"]:
            gk = state.gatekeeper_result
            if gk and gk.passed:
                return "advance_or_finish"
            if state.retries_count < state.max_retries:
                return "retry_patch"
            return "advance_or_finish"

        builder.add_conditional_edges(
            "gatekeeper",
            route_after_gatekeeper,
            {
                "advance_or_finish": "advance_or_finish",
                "retry_patch": "retry_patch",
            },
        )
        builder.add_edge("retry_patch", "fixer")

        # Routing from Advance
        def route_after_advance(state: AgentWorkflowState) -> Literal["investigator", "__end__"]:
            if state.current_case_idx >= len(state.cases):
                return END
            return "investigator"

        builder.add_conditional_edges(
            "advance_or_finish",
            route_after_advance,
            {"investigator": "investigator", END: END},
        )

        return builder.compile()

    def run(self, initial_state: AgentWorkflowState) -> AgentWorkflowState:
        """Executes the LangGraph workflow and returns the final state."""
        final_dict = self.graph.invoke(initial_state)
        # Update token usage from LLM service
        final_dict["token_usage"]["total_tokens"] = self.llm.total_tokens_consumed
        return AgentWorkflowState(**final_dict)
