from __future__ import annotations
from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, ConfigDict, Field

class SampleInfo(BaseModel):
    filename: Optional[str] = None
    sha256: Optional[str] = None
    image_base: Optional[str] = None
    arch: Optional[str] = None
    executable_format: Optional[str] = None
    subsystem: Optional[str] = None
    compile_timestamp_utc: Optional[str] = None
    dll_characteristics: List[str] = Field(default_factory=list)

class Finding(BaseModel):
    id: str
    severity: str
    confidence: int
    behavior: str
    function: Optional[str] = None
    function_entry: Optional[str] = None
    evidence: List[str] = Field(default_factory=list)
    evidence_calls: List[Dict[str, Any]] = Field(default_factory=list)
    evidence_mentions: List[Dict[str, Any]] = Field(default_factory=list)
    addresses: List[str] = Field(default_factory=list)
    navigation_addresses: List[str] = Field(default_factory=list)
    finding_scope: str = "behavior_candidate"
    exclude_from_rollups: bool = False
    evidence_scope: Optional[str] = None
    legacy_evidence_scope: Optional[str] = None
    evidence_scope_summary: Optional[str] = None
    chain_depth: int = 0
    group_evidence: List[Dict[str, Any]] = Field(default_factory=list)
    assessability: Dict[str, Any] = Field(default_factory=dict)
    parameter_evidence: List[Dict[str, Any]] = Field(default_factory=list)
    return_evidence: List[Dict[str, Any]] = Field(default_factory=list)
    contributes_to: List[str] = Field(default_factory=list)
    summary: Optional[str] = None

class PipelineStage(BaseModel):
    id: str
    status: Literal["completed", "degraded", "failed"]
    metrics: Dict[str, Any] = Field(default_factory=dict)
    error: Optional[Dict[str, Any]] = None
    input_schema_version: Optional[str] = None
    expected_schema_version: Optional[str] = None

class PipelineCapabilities(BaseModel):
    raw_pcode: bool = False
    high_pcode: bool = False
    intraprocedural_origin_tracing: bool = False
    interprocedural_data_flow: bool = False
    bounded_interprocedural_parameter_flow: bool = False
    internal_return_flow: bool = False
    bounded_return_to_argument_flow: bool = False
    dynamic_evidence: bool = False

class StaticPipeline(BaseModel):
    version: str
    mode: Literal["static_only"]
    input_schema_version: Optional[str] = None
    expected_input_schema_version: str
    stages: List[PipelineStage] = Field(default_factory=list)
    capabilities: PipelineCapabilities

class PcodeStats(BaseModel):
    function_count: int = 0
    function_with_high_pcode_count: int = 0
    raw_op_count: int = 0
    high_op_count: int = 0
    api_call_count: int = 0
    traced_argument_count: int = 0
    internal_call_count: int = 0
    parameter_binding_count: int = 0
    function_parameter_use_count: int = 0
    internal_return_use_count: int = 0
    internal_return_argument_use_count: int = 0
    origin_count: int = 0
    origin_kind_counts: Dict[str, int] = Field(default_factory=dict)
    constant_origin_percent: float = 0.0
    constant_origin_interpretation: str = "unavailable"
    identity_collision_count: int = 0

class PcodeAnalysis(BaseModel):
    functions: List[Dict[str, Any]] = Field(default_factory=list)
    api_calls: List[Dict[str, Any]] = Field(default_factory=list)
    internal_calls: List[Dict[str, Any]] = Field(default_factory=list)
    interprocedural_parameter_bindings: List[Dict[str, Any]] = Field(default_factory=list)
    function_parameter_uses: List[Dict[str, Any]] = Field(default_factory=list)
    internal_return_uses: List[Dict[str, Any]] = Field(default_factory=list)
    internal_return_argument_uses: List[Dict[str, Any]] = Field(default_factory=list)
    shared_value_evidence: List[Dict[str, Any]] = Field(default_factory=list)
    identity_collisions: List[Dict[str, Any]] = Field(default_factory=list)
    stats: PcodeStats
    limitations: List[str] = Field(default_factory=list)

class EvidenceGraphStats(BaseModel):
    node_count: int = 0
    edge_count: int = 0
    api_call_node_count: int = 0
    value_origin_node_count: int = 0
    internal_call_node_count: int = 0
    function_parameter_node_count: int = 0
    value_carrier_node_count: int = 0

class EvidenceGraph(BaseModel):
    nodes: List[Dict[str, Any]] = Field(default_factory=list)
    edges: List[Dict[str, Any]] = Field(default_factory=list)
    stats: EvidenceGraphStats

class SemanticDisasmResult(BaseModel):
    schema_version: str
    capture_provenance: str = "unknown"
    analysis_environment: Dict[str, Any] = Field(default_factory=dict)
    analyzer_observations: Dict[str, Any] = Field(default_factory=dict)
    analyzer_outcomes: Dict[str, Any] = Field(default_factory=dict)
    symbol_recovery: Dict[str, Any] = Field(default_factory=dict)
    engine: Dict[str, Any]
    rule_pack: Dict[str, Any] = Field(default_factory=dict)
    sample: SampleInfo
    sample_class: Dict[str, Any] = Field(default_factory=dict)
    channel_visibility: Dict[str, Dict[str, Any]] = Field(default_factory=dict)
    analysis_limitations: List[Dict[str, Any]] = Field(default_factory=list)
    coverage_verdict: Dict[str, Any] = Field(default_factory=dict)
    rule_assessability: List[Dict[str, Any]] = Field(default_factory=list)
    export_mode: str = "standard"
    export_limits: Dict[str, Any] = Field(default_factory=dict)
    export_budget: Dict[str, Any] = Field(default_factory=dict)
    deep_analysis: Dict[str, Any] = Field(default_factory=dict)
    export_warnings: List[Dict[str, Any]] = Field(default_factory=list)
    sections: List[Dict[str, Any]] = Field(default_factory=list)
    pe_metadata: Dict[str, Any] = Field(default_factory=dict)
    resources: List[Dict[str, Any]] = Field(default_factory=list)
    tls_callbacks: List[Dict[str, Any]] = Field(default_factory=list)
    overlay: Dict[str, Any] = Field(default_factory=dict)
    functions: List[Dict[str, Any]] = Field(default_factory=list)
    function_summaries: List[Dict[str, Any]] = Field(default_factory=list)
    function_details: Dict[str, Dict[str, Any]] = Field(default_factory=dict)
    analyst_workflow: Dict[str, Any] = Field(default_factory=dict)
    executive_summary: Dict[str, Any] = Field(default_factory=dict)
    call_transitions: List[Dict[str, Any]] = Field(default_factory=list)
    instructions: List[Dict[str, Any]] = Field(default_factory=list)
    imports: List[Dict[str, Any]] = Field(default_factory=list)
    exports: List[Dict[str, Any]] = Field(default_factory=list)
    api_index: List[Dict[str, Any]] = Field(default_factory=list)
    language_api_index: List[Dict[str, Any]] = Field(default_factory=list)
    basic_blocks: Dict[str, Any] = Field(default_factory=dict)
    strings: List[Dict[str, Any]] = Field(default_factory=list)
    observables: List[Dict[str, Any]] = Field(default_factory=list)
    xrefs: List[Dict[str, Any]] = Field(default_factory=list)
    iocs: Dict[str, List[Dict[str, Any]]] = Field(default_factory=dict)
    ioc_function_map: List[Dict[str, Any]] = Field(default_factory=list)
    findings: List[Finding] = Field(default_factory=list)
    finding_instances: List[Finding] = Field(default_factory=list)
    behavior_rollups: List[Dict[str, Any]] = Field(default_factory=list)
    dynamic_api_resolutions: List[Dict[str, Any]] = Field(default_factory=list)
    dynamic_api_invocations: List[Dict[str, Any]] = Field(default_factory=list)
    behavior_chains: List[Dict[str, Any]] = Field(default_factory=list)
    interprocedural_graph: Dict[str, Any] = Field(default_factory=dict)
    analysis_itinerary: Dict[str, Any] = Field(default_factory=dict)
    pipeline: StaticPipeline
    pcode_analysis: PcodeAnalysis
    evidence_graph: EvidenceGraph
    breakpoint_candidates: List[Dict[str, Any]] = Field(default_factory=list)
    performance_metrics: Dict[str, Any] = Field(default_factory=dict)
    raw_stats: Dict[str, Any] = Field(default_factory=dict)


class FridaScopeSessionV2(BaseModel):
    """Bounded UI/navigation projection; deliberately excludes instructions."""
    model_config = ConfigDict(extra="forbid")
    schema_version: Literal["fridascope.session.v2"]
    source_schema_version: str
    capture_provenance: str
    analysis_environment: Dict[str, Any] = Field(default_factory=dict)
    analyzer_observations: Dict[str, Any] = Field(default_factory=dict)
    analyzer_outcomes: Dict[str, Any] = Field(default_factory=dict)
    symbol_recovery: Dict[str, Any] = Field(default_factory=dict)
    engine: Dict[str, Any]
    rule_pack: Dict[str, Any]
    sample: SampleInfo
    sample_class: Dict[str, Any]
    channel_visibility: Dict[str, Dict[str, Any]]
    analysis_limitations: List[Dict[str, Any]]
    coverage_verdict: Dict[str, Any]
    rule_assessability: List[Dict[str, Any]]
    behavior_rollups: List[Dict[str, Any]]
    finding_instances: List[Finding]
    observables: List[Dict[str, Any]]
    findings: List[Finding] = Field(default_factory=list)
    breakpoint_candidates: List[Dict[str, Any]] = Field(default_factory=list)
    export_mode: Optional[str] = None
    export_budget: Dict[str, Any] = Field(default_factory=dict)
    pipeline: Optional[StaticPipeline] = None
    deep_analysis: Dict[str, Any] = Field(default_factory=dict)
    export_warnings: List[Dict[str, Any]] = Field(default_factory=list)
    raw_stats: Dict[str, Any] = Field(default_factory=dict)
    pe_metadata: Dict[str, Any] = Field(default_factory=dict)
    sections: List[Dict[str, Any]] = Field(default_factory=list)
    analysis_itinerary: Dict[str, Any] = Field(default_factory=dict)
    call_transitions: List[Dict[str, Any]] = Field(default_factory=list)
    function_summaries: List[Dict[str, Any]] = Field(default_factory=list)
    analyst_workflow: Dict[str, Any] = Field(default_factory=dict)
    executive_summary: Dict[str, Any] = Field(default_factory=dict)
    behavior_chains: List[Dict[str, Any]] = Field(default_factory=list)
    iocs: Dict[str, List[Dict[str, Any]]] = Field(default_factory=dict)
    ioc_function_map: List[Dict[str, Any]] = Field(default_factory=list)
    api_index: List[Dict[str, Any]] = Field(default_factory=list)
    language_api_index: List[Dict[str, Any]] = Field(default_factory=list)
