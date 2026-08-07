from __future__ import annotations
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field

class SampleInfo(BaseModel):
    filename: Optional[str] = None
    sha256: Optional[str] = None
    image_base: Optional[str] = None
    arch: Optional[str] = None
    executable_format: Optional[str] = None

class Finding(BaseModel):
    id: str
    severity: str
    confidence: int
    behavior: str
    function: Optional[str] = None
    function_entry: Optional[str] = None
    evidence: List[str] = Field(default_factory=list)
    addresses: List[str] = Field(default_factory=list)
    summary: Optional[str] = None

class SemanticDisasmResult(BaseModel):
    schema_version: str
    engine: Dict[str, Any]
    sample: SampleInfo
    sections: List[Dict[str, Any]] = Field(default_factory=list)
    functions: List[Dict[str, Any]] = Field(default_factory=list)
    function_summaries: List[Dict[str, Any]] = Field(default_factory=list)
    instructions: List[Dict[str, Any]] = Field(default_factory=list)
    imports: List[Dict[str, Any]] = Field(default_factory=list)
    exports: List[Dict[str, Any]] = Field(default_factory=list)
    basic_blocks: Dict[str, Any] = Field(default_factory=dict)
    strings: List[Dict[str, Any]] = Field(default_factory=list)
    xrefs: List[Dict[str, Any]] = Field(default_factory=list)
    findings: List[Finding] = Field(default_factory=list)
    behavior_chains: List[Dict[str, Any]] = Field(default_factory=list)
    interprocedural_graph: Dict[str, Any] = Field(default_factory=dict)
    breakpoint_candidates: List[Dict[str, Any]] = Field(default_factory=list)
    raw_stats: Dict[str, Any] = Field(default_factory=dict)
