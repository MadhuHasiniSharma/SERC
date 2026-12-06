import os
import json
import time
from qdrant_client import QdrantClient
from qdrant_client.models import VectorParams, Distance, PointStruct
from fastembed import TextEmbedding

QDRANT_HOST = os.getenv("QDRANT_HOST", "localhost")
QDRANT_PORT = int(os.getenv("QDRANT_PORT", "6333"))

client = QdrantClient(host=QDRANT_HOST, port=QDRANT_PORT, timeout=120.0, check_compatibility=False)
embed_model = TextEmbedding(model_name="sentence-transformers/all-MiniLM-L6-v2")

NIST_CSF_DETAILED = [
    {"subcat": "GV.PO-01", "name": "Organizational Context", "desc": "Organizational mission, objectives, stakeholders, and legal/regulatory requirements are understood and prioritized.", "function": "GOVERN"},
    {"subcat": "GV.RM-01", "name": "Risk Management Strategy", "desc": "Risk management processes are established, communicated, and agreed to by organizational stakeholders across business lines.", "function": "GOVERN"},
    {"subcat": "ID.AM-01", "name": "Asset Management", "desc": "Inventories of hardware, software, services, and external information systems are maintained and periodically reconciled with network scanners.", "function": "IDENTIFY"},
    {"subcat": "ID.RA-01", "name": "Vulnerability Management", "desc": "Asset vulnerabilities are identified, validated, and recorded using automated vulnerability scanning tools and threat intelligence feeds.", "function": "IDENTIFY"},
    {"subcat": "PR.AA-01", "name": "Identity & Access Control", "desc": "Identities and credentials for authorized users, services, and hardware are managed, verified, and bound to physical authentication tokens.", "function": "PROTECT"},
    {"subcat": "PR.DS-01", "name": "Data Security & Confidentiality", "desc": "Data-at-rest and data-in-transit are protected using approved cryptographic standards, key management policies, and access controls.", "function": "PROTECT"},
    {"subcat": "PR.PS-01", "name": "Platform Security", "desc": "Configuration baselines are enforced across endpoints, servers, and cloud resources with automated configuration drift detection.", "function": "PROTECT"},
    {"subcat": "DE.CM-01", "name": "Continuous Monitoring", "desc": "Networks, computing infrastructure, and user behaviors are continuously monitored to identify anomalies and potential compromise indicators.", "function": "DETECT"},
    {"subcat": "DE.AE-01", "name": "Adversary Event Analysis", "desc": "Anomalous events are analyzed, correlated with MITRE ATT&CK techniques, and prioritized based on impact to critical business operations.", "function": "DETECT"},
    {"subcat": "RS.MA-01", "name": "Incident Response Management", "desc": "Incident response plans are executed immediately upon confirmation of malicious cyber activity to contain adverse operational impact.", "function": "RESPOND"},
    {"subcat": "RS.AN-01", "name": "Incident Analysis", "desc": "Triage, digital forensics, and root-cause analysis are performed to determine initial compromise vectors and scope of unauthorized access.", "function": "RESPOND"},
    {"subcat": "RS.MI-01", "name": "Containment & Mitigation", "desc": "Active mitigation activities including host network isolation, process termination, and credential revocation are executed swiftly.", "function": "RESPOND"},
    {"subcat": "RC.RP-01", "name": "Recovery Planning", "desc": "Restoration activities are coordinated to return affected systems to normal operations using verified offline golden baselines.", "function": "RECOVER"}
]

IR_DEEP_PLAYBOOKS = [
    {
        "type": "T1078 - Valid Accounts Compromise",
        "phase": "Preparation",
        "guidance": "Maintain immutable event logging for Kerberos TGT requests, active directory authentication, and multi-factor authentication enrollment flows."
    },
    {
        "type": "T1078 - Valid Accounts Compromise",
        "phase": "Containment",
        "guidance": "Immediately disable compromised Active Directory user account. Terminate active Kerberos and OAuth token sessions across identity providers."
    },
    {
        "type": "T1078 - Valid Accounts Compromise",
        "phase": "Eradication",
        "guidance": "Audit VPN and remote gateway authentication logs for concurrent logins from anomalous geographic IP ranges. Identify dropped persistence mechanisms."
    },
    {
        "type": "T1078 - Valid Accounts Compromise",
        "phase": "Recovery",
        "guidance": "Rotate master service account keys and user passwords. Enforce hardware-backed FIDO2 multi-factor authentication tokens."
    },
    {
        "type": "T1486 - Ransomware Data Encryption",
        "phase": "Containment",
        "guidance": "Sever all physical and virtual network interfaces. Halt file-system synchronization tasks and terminate active SMB network share connections."
    },
    {
        "type": "T1486 - Ransomware Data Encryption",
        "phase": "Eradication",
        "guidance": "Capture volatile RAM dump for forensic key recovery. Identify and terminate the encryptor execution process tree in memory."
    },
    {
        "type": "T1486 - Ransomware Data Encryption",
        "phase": "Recovery",
        "guidance": "Verify offline backup integrity before restoration. Restore critical virtual machine volumes from immutable, air-gapped snapshots."
    },
    {
        "type": "T1059.001 - PowerShell Scripting Execution",
        "phase": "Containment",
        "guidance": "Apply host-level firewall drop rules via Wazuh Active Response. Terminate powershell.exe, pwsh.exe, and spawned cmd.exe parent-child processes."
    },
    {
        "type": "T1059.001 - PowerShell Scripting Execution",
        "phase": "Eradication",
        "guidance": "Examine Windows Event ID 4104 script block execution logs. Decode Base64 payloads and purge staged PowerShell artifacts from %TEMP% and %APPDATA%."
    },
    {
        "type": "T1059.001 - PowerShell Scripting Execution",
        "phase": "Recovery",
        "guidance": "Enforce PowerShell Constrained Language Mode and configure AppLocker or Windows Defender Application Control (WDAC) script enforcement."
    },
    {
        "type": "T1003 - OS Credential Dumping",
        "phase": "Containment",
        "guidance": "Isolate host from enterprise network segment. Terminate unauthorized memory inspection tools attempting handles on lsass.exe."
    },
    {
        "type": "T1003 - OS Credential Dumping",
        "phase": "Eradication",
        "guidance": "Reset enterprise domain administrative passwords and invalidate Kerberos ticket-granting service (TGS) tickets across all domain controllers."
    },
    {
        "type": "T1003 - OS Credential Dumping",
        "phase": "Recovery",
        "guidance": "Deploy Windows Defender Credential Guard, enable LSA RunAsPPL protection, and verify Protected Users Security Group membership."
    }
]

def reindex_deep_collections():
    print("[*] Re-indexing collections with deep chunking...")

    # 1. NIST Collection
    nist_docs = []
    for item in NIST_CSF_DETAILED:
        full_text = f"NIST CSF 2.0 Subcategory {item['subcat']}: {item['name']}. Function: {item['function']}. Details: {item['desc']}"
        nist_docs.append({"text": full_text, "metadata": item})
        
    print(f"[*] Ingesting {len(nist_docs)} structured subcategory points into 'nist_knowledge'...")
    embeddings = list(embed_model.embed([d["text"] for d in nist_docs]))
    points = [
        PointStruct(id=1000 + i, vector=embeddings[i].tolist(), payload=nist_docs[i]["metadata"])
        for i in range(len(nist_docs))
    ]
    
    # Use wait=False and explicit timeout parameter to avoid socket blocking
    client.upsert(collection_name="nist_knowledge", points=points, wait=False)
    time.sleep(1)

    # 2. General IR Playbooks Collection
    ir_docs = []
    for item in IR_DEEP_PLAYBOOKS:
        full_text = f"IR Playbook [{item['type']}] Phase {item['phase']}: {item['guidance']}"
        ir_docs.append({"text": full_text, "metadata": item})

    print(f"[*] Ingesting {len(ir_docs)} granular playbook phases into 'general_ir_knowledge'...")
    embeddings = list(embed_model.embed([d["text"] for d in ir_docs]))
    points = [
        PointStruct(id=2000 + i, vector=embeddings[i].tolist(), payload=ir_docs[i]["metadata"])
        for i in range(len(ir_docs))
    ]
    client.upsert(collection_name="general_ir_knowledge", points=points, wait=False)
    time.sleep(1)

    # Retrieve current counts
    mitre_count = client.get_collection("mitre_knowledge").points_count
    nist_count = client.get_collection("nist_knowledge").points_count
    ir_count = client.get_collection("general_ir_knowledge").points_count
    total_vectors = mitre_count + nist_count + ir_count

    print(f"\n[+] Re-indexing complete!")
    print(f"    - mitre_knowledge:      {mitre_count} vectors")
    print(f"    - nist_knowledge:       {nist_count} vectors")
    print(f"    - general_ir_knowledge: {ir_count} vectors")
    print(f"    - TOTAL REPOSITORIES:   {total_vectors} vectors")

if __name__ == "__main__":
    reindex_deep_collections()
