import os
import time
import httpx
from typing import List, Optional, Dict, Any
from fastapi import FastAPI, HTTPException, Body
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from qdrant_client import QdrantClient
from fastembed import TextEmbedding

# ==============================================================================
# 1. APPLICATION & CLIENT CONFIGURATION
# ==============================================================================
app = FastAPI(
    title="SERC - Security Event Response Copilot API",
    description="Decoupled AI SOC Copilot with Tri-Collection RAG and Local Ollama",
    version="2.2.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

QDRANT_URL = os.getenv("QDRANT_URL", "http://localhost:6333").rstrip("/")
QDRANT_API_KEY = os.getenv("QDRANT_API_KEY") or None
OLLAMA_URL = (os.getenv("OLLAMA_BASE_URL") or os.getenv("OLLAMA_URL", "http://127.0.0.1:11434")).rstrip("/")
DEFAULT_MODEL = os.getenv("OLLAMA_MODEL", "mistral")  # Set to "llama3.2" if you pulled llama3.2

qdrant = QdrantClient(url=QDRANT_URL, api_key=QDRANT_API_KEY)
embedder = TextEmbedding(model_name="sentence-transformers/all-MiniLM-L6-v2")

# ==============================================================================
# 2. DATA SCHEMAS
# ==============================================================================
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

class SecurityEvent(BaseModel):
    id: str
    timestamp: str
    level: int
    rule_id: str
    description: str
    agent_name: str
    agent_id: str
    technique_id: str
    mitre: MitreTechnique
    compliance: ComplianceMapping
    isolated: bool = False
    raw_log: Optional[Dict[str, Any]] = None

class ChatRequest(BaseModel):
    message: str
    incident_id: Optional[str] = None
    technique_id: Optional[str] = None

class ActiveResponseRequest(BaseModel):
    incident_id: str
    action: str
    target_host: str
    process_name: Optional[str] = None

# ==============================================================================
# 3. 12 ADVERSARY SCENARIOS & TABLE 4 COMPLIANCE
# ==============================================================================
SCENARIOS_DATABASE: Dict[str, Dict[str, Any]] = {
    "T1078": {
        "technique_name": "Valid Accounts Abuse",
        "tactic": "Defense Evasion / Initial Access",
        "level": 10,
        "rule_id": "100101",
        "desc": "Atomic Red Team: Valid Accounts Abuse (T1078) on domain controller.",
        "compliance": {
            "pci_dss": "Req 8.2: Implement strong multi-factor authentication",
            "hipaa": "§164.312(a)(1): Unique user identification & access control",
            "gdpr": "Art 32: Security of processing and authentication integrity",
            "nist_800_53": "AC-2: Account Management & IA-2: Identification/Auth"
        }
    },
    "T1586": {
        "technique_name": "Compromised Cloud Account",
        "tactic": "Initial Access",
        "level": 10,
        "rule_id": "100102",
        "desc": "Anomalous OAuth token grant and mailbox rule forwarding detected.",
        "compliance": {
            "pci_dss": "Req 8.3: Secure remote access via verified identity",
            "hipaa": "§164.308(a)(4): Information access management controls",
            "gdpr": "Art 33: Timely notification of enterprise account breach",
            "nist_800_53": "AC-3: Access Enforcement & IA-5: Authenticator Mgmt"
        }
    },
    "T1486": {
        "technique_name": "Data Encrypted for Impact",
        "tactic": "Impact",
        "level": 14,
        "rule_id": "100103",
        "desc": "High-volume disk entropy and shadow copy truncation (vssadmin delete shadows).",
        "compliance": {
            "pci_dss": "Req 10.5: Secure and protect audit trail and backup files",
            "hipaa": "§164.308(a)(7): Implement disaster recovery contingency plan",
            "gdpr": "Art 32(1)(c): Ability to restore availability after an incident",
            "nist_800_53": "CP-9: Information System Backup & CP-10: System Recovery"
        }
    },
    "T1485": {
        "technique_name": "Data Destruction",
        "tactic": "Impact",
        "level": 14,
        "rule_id": "100104",
        "desc": "Raw block device overwrite utility initiated on file cluster.",
        "compliance": {
            "pci_dss": "Req 3.4: Protect stored cardholder data against corruption",
            "hipaa": "§164.312(c)(1): Enforce electronic data integrity mechanisms",
            "gdpr": "Art 32(1)(b): Ensure ongoing confidentiality and integrity",
            "nist_800_53": "SI-12: Information Handling and Discarding Controls"
        }
    },
    "T1204.002": {
        "technique_name": "Malicious File Execution",
        "tactic": "Execution",
        "level": 8,
        "rule_id": "100105",
        "desc": "Detected Atomic Red Team: Technique T1204.002 on asset WIN-SRV-PROD01.",
        "compliance": {
            "pci_dss": "Req 5.1: Deploy anti-malware software on all systems",
            "hipaa": "§164.308(a)(5): Protection from Malicious Software",
            "gdpr": "Art 25: Data protection by design and default safeguards",
            "nist_800_53": "SI-3: Malicious Code Protection and Signature Scanning"
        }
    },
    "T1059.001": {
        "technique_name": "PowerShell Script Execution",
        "tactic": "Execution",
        "level": 8,
        "rule_id": "100106",
        "desc": "Encoded PowerShell execution with executionpolicy bypass flag.",
        "compliance": {
            "pci_dss": "Req 2.2: System configuration standards for command interpreters",
            "hipaa": "§164.312(e)(1): Technical safeguard for unauthorized execution",
            "gdpr": "Art 32: Technical measures to prevent system subversion",
            "nist_800_53": "CM-7: Least Functionality & SI-4: System Monitoring"
        }
    },
    "T1566.001": {
        "technique_name": "Spearphishing Attachment",
        "tactic": "Initial Access",
        "level": 7,
        "rule_id": "100107",
        "desc": "Inbound email containing weaponized macro-enabled template dropped in AppData.",
        "compliance": {
            "pci_dss": "Req 5.2: Ensure anti-virus mechanisms actively screen attachments",
            "hipaa": "§164.308(a)(5): Security awareness and malicious link detection",
            "gdpr": "Art 32: Perimeter protection of user mailboxes",
            "nist_800_53": "AT-2: Security Awareness & SI-3: Malicious Code Defense"
        }
    },
    "T1566.002": {
        "technique_name": "Spearphishing Link",
        "tactic": "Initial Access",
        "level": 7,
        "rule_id": "100108",
        "desc": "User navigated to malicious credential harvesting URL from email link.",
        "compliance": {
            "pci_dss": "Req 8.2: Protect against unauthorized credential extraction",
            "hipaa": "§164.308(a)(5): User verification training on suspicious URLs",
            "gdpr": "Art 25: Prevent exposure of credential data",
            "nist_800_53": "SC-7: Boundary Protection & SI-4: Egress Monitoring"
        }
    },
    "T1082": {
        "technique_name": "System Information Discovery",
        "tactic": "Discovery",
        "level": 6,
        "rule_id": "100109",
        "desc": "Atomic Red Team: Discovery utilities (systeminfo, hostname, wmic) executed.",
        "compliance": {
            "pci_dss": "Req 10.2: Implement automated audit trails for recon events",
            "hipaa": "§164.312(b): Audit controls recording reconnaissance activity",
            "gdpr": "Art 32: Continuous confidentiality monitoring",
            "nist_800_53": "AU-2: Event Logging & AC-6: Least Privilege Restriction"
        }
    },
    "T1016": {
        "technique_name": "System Network Configuration Discovery",
        "tactic": "Discovery",
        "level": 6,
        "rule_id": "100110",
        "desc": "Rapid enumeration of local route tables, ARP cache, and ipconfig calls.",
        "compliance": {
            "pci_dss": "Req 1.1: Formal process for testing network connections",
            "hipaa": "§164.312(e)(1): Transmission security & internal routing checks",
            "gdpr": "Art 32: Prevent internal topology mapping",
            "nist_800_53": "CA-3: Information Exchange & SC-7: Boundary Protection"
        }
    },
    "T1003": {
        "technique_name": "OS Credential Dumping",
        "tactic": "Credential Access",
        "level": 12,
        "rule_id": "100111",
        "desc": "Attempted read handle access on lsass.exe process memory.",
        "compliance": {
            "pci_dss": "Req 8.2: Render all stored authentication credentials unreadable",
            "hipaa": "§164.312(a)(2)(iv): Encryption and credential storage protection",
            "gdpr": "Art 32: Protection of privileged user authentication stores",
            "nist_800_53": "IA-5: Authenticator Management & SC-28: Protection at Rest"
        }
    },
    "T1070.001": {
        "technique_name": "Clear Windows Event Logs",
        "tactic": "Defense Evasion",
        "level": 10,
        "rule_id": "100112",
        "desc": "wevtutil.exe cl Security invoked to truncate system security audit logs.",
        "compliance": {
            "pci_dss": "Req 10.5.5: Use file-integrity monitoring on security logs",
            "hipaa": "§164.312(b): Protect immutable audit log records against deletion",
            "gdpr": "Art 33: Maintaining forensic evidence for breach auditing",
            "nist_800_53": "AU-9: Protection of Audit Information & AU-11: Audit Retention"
        }
    }
}

active_events: List[SecurityEvent] = []

def seed_default_events():
    now_str = time.strftime("%I:%M %p")
    default_ids = ["T1204.002", "T1078", "T1486", "T1082"]
    for idx, tid in enumerate(default_ids):
        data = SCENARIOS_DATABASE[tid]
        event = SecurityEvent(
            id=f"atomic-{tid.lower()}-{int(time.time()) + idx}",
            timestamp=now_str,
            level=data["level"],
            rule_id=data["rule_id"],
            description=data["desc"],
            agent_name="WIN-SRV-PROD01",
            agent_id="001",
            technique_id=tid,
            mitre=MitreTechnique(
                technique_id=tid,
                technique_name=data["technique_name"],
                tactic=data["tactic"],
                explanation=data["desc"]
            ),
            compliance=ComplianceMapping(**data["compliance"]),
            isolated=False
        )
        active_events.append(event)

seed_default_events()

# ==============================================================================
# 4. TRI-COLLECTION RAG ENGINE
# ==============================================================================
def _query_collection(collection_name: str, query_vector: List[float], limit: int = 2) -> List[str]:
    try:
        if hasattr(qdrant, "query_points"):
            res = qdrant.query_points(collection_name=collection_name, query=query_vector, limit=limit)
            hits = res.points
        else:
            hits = qdrant.search(collection_name=collection_name, query_vector=query_vector, limit=limit)
        return [hit.payload.get("text", "") for hit in hits if hit.payload]
    except Exception:
        return []

def retrieve_tri_collection_context(query_text: str) -> Dict[str, List[str]]:
    query_vector = list(embedder.embed([query_text]))[0].tolist()
    return {
        "mitre": _query_collection("mitre_knowledge", query_vector, limit=2),
        "nist": _query_collection("nist_knowledge", query_vector, limit=2),
        "ir_playbooks": _query_collection("general_ir_knowledge", query_vector, limit=2),
    }

# ==============================================================================
# 5. LOCAL OLLAMA INFERENCE CONTROLLER
# ==============================================================================
async def query_local_ollama(prompt: str) -> str:
    """Invokes local Ollama mistral model with deterministic parameters."""
    payload = {
        "model": DEFAULT_MODEL,
        "prompt": prompt,
        "stream": False,
        "options": {
            "temperature": 0.1,
            "top_p": 0.9
        }
    }
    try:
        async with httpx.AsyncClient(timeout=180.0) as client:
            resp = await client.post(f"{OLLAMA_URL}/api/generate", json=payload)
            if resp.status_code == 200:
                text = resp.json().get("response", "").strip()
                return text if text else "No response generated by model."
            return f"[Ollama Error {resp.status_code}]: {resp.text}"
    except Exception as e:
        return f"[Ollama Connection Error: {str(e)}]"

@app.post("/api/v1/chat")
@app.post("/api/chat")
async def chat_with_copilot(req: ChatRequest):
    tid = req.technique_id or "T1204.002"
    scenario_info = SCENARIOS_DATABASE.get(tid, {})

    rag_context = retrieve_tri_collection_context(f"{tid} {scenario_info.get('technique_name', '')} {req.message}")

    prompt = f"""You are SERC, an expert AI SOC analyst following NIST SP 800-61 Rev. 2.
Incident: {tid} ({scenario_info.get('technique_name', 'Unknown')})
Host: WIN-SRV-PROD01

Analyst Query: {req.message}

Provide a direct, concise incident response answer:"""

    reply_text = await query_local_ollama(prompt)
    return {
        "reply": reply_text,
        "response": reply_text,
        "message": reply_text,
        "rag_sources": rag_context
    }

# ==============================================================================
# 6. REST API ENDPOINTS
# ==============================================================================
@app.get("/api/v1/health")
@app.get("/api/health")
async def health_check():
    return {
        "status": "healthy",
        "engine": "Local Ollama",
        "ollama_url": OLLAMA_URL,
        "collections": ["mitre_knowledge", "nist_knowledge", "general_ir_knowledge"]
    }

@app.get("/api/v1/events", response_model=Dict[str, List[SecurityEvent]])
@app.get("/api/events")
async def get_events():
    return {"events": active_events}

@app.post("/api/v1/emulate")
@app.post("/api/emulate")
async def emulate_scenario(data: Dict[str, str] = Body(...)):
    technique_id = data.get("technique_id", "T1078")
    if technique_id not in SCENARIOS_DATABASE:
        raise HTTPException(status_code=400, detail="Unknown technique scenario.")

    scenario = SCENARIOS_DATABASE[technique_id]
    new_event = SecurityEvent(
        id=f"atomic-{technique_id.lower()}-{int(time.time())}",
        timestamp=time.strftime("%I:%M %p"),
        level=scenario["level"],
        rule_id=scenario["rule_id"],
        description=scenario["desc"],
        agent_name="WIN-SRV-PROD01",
        agent_id="001",
        technique_id=technique_id,
        mitre=MitreTechnique(
            technique_id=technique_id,
            technique_name=scenario["technique_name"],
            tactic=scenario["tactic"],
            explanation=scenario["desc"]
        ),
        compliance=ComplianceMapping(**scenario["compliance"]),
        isolated=False
    )

    active_events.insert(0, new_event)
    return {"status": "success", "event": new_event}

@app.post("/api/v1/analyze")
@app.post("/api/analyze")
async def analyze_incident(data: Dict[str, Any] = Body(...)):
    tid = data.get("technique_id") or "T1078"
    scenario_info = SCENARIOS_DATABASE.get(tid, {})

    rag_context = retrieve_tri_collection_context(
        f"{tid} {scenario_info.get('technique_name', '')} {scenario_info.get('desc', '')}"
    )

    rag_prompt = f"""[INST] You are SERC (Security Event Response Copilot), an expert AI SOC analyst operating under NIST SP 800-61 Rev. 2 and MITRE ATT&CK guidelines.
Analyze the security incident alert and generate an immediate operational response.

INCIDENT DETAILS:
- Technique ID: {tid} ({scenario_info.get('technique_name', 'Unknown')})
- Tactic: {scenario_info.get('tactic', 'Execution')}
- Target Host: WIN-SRV-PROD01
- Alert Description: {scenario_info.get('desc', data.get('description', 'Suspicious activity detected'))}

RETRIEVED MITRE ATT&CK CONTEXT:
{chr(10).join(f"- {c}" for c in rag_context["mitre"]) or "None retrieved."}

RETRIEVED NIST CSF 2.0 CONTEXT:
{chr(10).join(f"- {c}" for c in rag_context["nist"]) or "None retrieved."}

RETRIEVED INCIDENT RESPONSE PLAYBOOK CONTEXT:
{chr(10).join(f"- {c}" for c in rag_context["ir_playbooks"]) or "Standard containment procedures apply."}

Provide a structured incident response:
1. Containment (Immediate host & network isolation)
2. Eradication (Artifact and process removal)
3. Recovery (Service restoration & verification)
[/INST]"""

    response_text = await query_local_ollama(rag_prompt)

    return {
        "status": "success",
        "analysis": response_text,
        "recommendations": response_text,
        "mitre_details": scenario_info,
        "mitre_analysis": [
            {
                "technique_id": tid,
                "technique_name": scenario_info.get("technique_name", "Unknown Technique"),
                "tactic": scenario_info.get("tactic", "Execution"),
                "description": scenario_info.get("desc", "")
            }
        ],
        "containment_steps": [
            "Isolate the affected host endpoint from the local network segment immediately.",
            "Revoke active compromised session credentials and terminate active tokens.",
            "Deploy host firewall rules (wazuh-firewall-drop) to prevent lateral traversal."
        ],
        "eradication_steps": [
            "Terminate spawned execution processes and script interpreter trees.",
            "Purge staged payload binaries and temporary dropped artifacts.",
            "Inspect registry keys and scheduled task registries for persistence entries."
        ],
        "recovery_steps": [
            "Restore verified configuration templates and system integrity state.",
            "Re-enable endpoint monitoring agents and validate event logging streams.",
            "Monitor perimeter security feeds for recurring credential or network anomalies."
        ],
        "compliance": scenario_info.get("compliance", {}),
        "rag_sources": rag_context
    }

@app.post("/api/v1/events/{event_id}/analyze")
@app.post("/api/events/{event_id}/analyze")
async def analyze_by_event_id(event_id: str, data: Dict[str, Any] = Body(default={})):
    if not data.get("technique_id"):
        for tid in SCENARIOS_DATABASE.keys():
            if tid.lower() in event_id.lower():
                data["technique_id"] = tid
                break
    return await analyze_incident(data)

@app.post("/api/v1/chat")
@app.post("/api/chat")
async def chat_with_copilot(req: ChatRequest):
    tid = req.technique_id or "T1204.002"
    scenario_info = SCENARIOS_DATABASE.get(tid, {})

    rag_context = retrieve_tri_collection_context(f"{tid} {scenario_info.get('technique_name', '')} {req.message}")

    rag_prompt = f"""[INST] You are SERC (Security Event Response Copilot), an expert AI SOC analyst operating under NIST SP 800-61 Rev. 2 and MITRE ATT&CK guidelines.
Analyze the incident alert and answer the analyst query deterministically.

CURRENT INCIDENT:
- Technique ID: {tid} ({scenario_info.get('technique_name', 'Unknown')})
- Tactic: {scenario_info.get('tactic', 'Execution')}
- Target Host: WIN-SRV-PROD01

RETRIEVED MITRE ATT&CK CONTEXT:
{chr(10).join(f"- {c}" for c in rag_context["mitre"]) or "None retrieved."}

RETRIEVED NIST CSF 2.0 CONTEXT:
{chr(10).join(f"- {c}" for c in rag_context["nist"]) or "None retrieved."}

RETRIEVED INCIDENT RESPONSE PLAYBOOK CONTEXT:
{chr(10).join(f"- {c}" for c in rag_context["ir_playbooks"]) or "Standard containment procedures apply."}

ANALYST QUERY:
{req.message}

Provide a concise, phased response covering:
1. Containment (Immediate isolation actions)
2. Eradication (Artifact removal)
3. Recovery (Service restoration & verification)
[/INST]"""

    response_text = await query_local_ollama(rag_prompt)
    return {
        "reply": response_text,
        "rag_sources": rag_context
    }

@app.post("/api/v1/active-response")
@app.post("/api/active-response")
async def execute_active_response(action_req: ActiveResponseRequest):
    for ev in active_events:
        if ev.id == action_req.incident_id:
            if action_req.action == "isolate":
                ev.isolated = True
            break

    return {
        "status": "executed",
        "action": action_req.action,
        "target": action_req.target_host,
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "rule": f"wazuh-firewall-drop-{action_req.target_host}"
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app.main:app", host="0.0.0.0", port=8000, reload=True)