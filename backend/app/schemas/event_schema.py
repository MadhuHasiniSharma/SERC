from pydantic import BaseModel
from typing import List, Optional, Dict

class MitreTechnique(BaseModel):
    technique_id: str
    technique_name: str
    tactic: str
    explanation: str

class ComplianceMapping(BaseModel):
    pci_dss: Optional[str] = None
    hipaa: Optional[str] = None
    gdpr: Optional[str] = None
    nist_800_53: Optional[str] = None

class EventAnalysis(BaseModel):
    summary: str
    severity: str
    confidence: float
    primary_issue: str
    affected_asset: str
    risk_assessment: str
    potential_impact: str
    compliance: ComplianceMapping
    mitre_analysis: List[MitreTechnique] = []
    containment_steps: List[str] = []
    eradication_steps: List[str] = []
    recovery_steps: List[str] = []
    post_incident_steps: List[str] = []
    llm_latency_ms: Optional[int] = 120

class ChatRequest(BaseModel):
    message: str

class ChatResponse(BaseModel):
    reply: str
    referenced_techniques: List[str] = []
    recommended_action: Optional[str] = None

class RemediationRequest(BaseModel):
    action: str
    target_asset: str
    target_detail: Optional[str] = None

class RemediationResponse(BaseModel):
    status: str
    action: str
    target_asset: str
    message: str
    timestamp: str
