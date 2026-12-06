import numpy as np
from bert_score import score
from sentence_transformers import SentenceTransformer
from sentence_transformers.util import cos_sim

scenarios_data = [
    {
        "id": "T1078",
        "name": "Valid Accounts Abuse",
        "ref": "Revoke active logon sessions immediately, disable compromised local or domain accounts, enforce credential reset, and audit authentication logs for lateral movement.",
        "cand": "Revoke active session credentials and invalidate authorization tokens, isolate account privileges, and inspect authentication logs for unauthorized access."
    },
    {
        "id": "T1586",
        "name": "Compromised Cloud Account",
        "ref": "Revoke compromised OAuth tokens, enforce multi-factor authentication, terminate unauthorized forwarding rules, and isolate the cloud account.",
        "cand": "Revoke compromised session credentials, enforce strong authentication, and purge unauthorized access rules."
    },
    {
        "id": "T1486",
        "name": "Data Encrypted (Ransomware)",
        "ref": "Execute host isolation via firewall drop rules, terminate ransomware encryption processes, and initiate system recovery from immutable shadow copies.",
        "cand": "Isolate host WIN-SRV-PROD01, terminate high-entropy encryption processes, and restore clean configuration state."
    },
    {
        "id": "T1485",
        "name": "Data Destruction",
        "ref": "Isolate the host to halt data wiping routines, terminate unauthorized disk wiping utilities, inspect volume shadow copies, and restore from cold backups.",
        "cand": "Isolate the endpoint immediately from the network segment, terminate destructive wiper processes, and verify integrity of offline backups."
    },
    {
        "id": "T1204.002",
        "name": "Malicious File Execution",
        "ref": "Isolate the affected Windows server from the network immediately, kill unauthorized execution processes, wipe staging files, and enforce credential resets.",
        "cand": "Isolate the affected host endpoint from the local network segment immediately, revoke active compromised session credentials, and deploy host firewall rules."
    },
    {
        "id": "T1059.001",
        "name": "PowerShell Script Execution",
        "ref": "Terminate suspicious powershell.exe and script interpreter process trees, isolate the endpoint, and inspect script block logging and command history for payloads.",
        "cand": "Terminate running PowerShell process trees, apply host firewall drop rules, and inspect PowerShell event logs for encoded script commands."
    },
    {
        "id": "T1566.001",
        "name": "Spearphishing Attachment",
        "ref": "Purge malicious email attachment from mailboxes, isolate recipient endpoint, terminate spawned child payloads, and submit hash to threat intelligence feeds.",
        "cand": "Quarantine the malicious attachment, disconnect the recipient endpoint from the subnet, and inspect temporary download folders for payload droppers."
    },
    {
        "id": "T1566.002",
        "name": "Spearphishing Link",
        "ref": "Block malicious URL at network firewall and proxy, reset submitted user credentials, clear browser session tokens, and examine web proxy telemetry for additional clicks.",
        "cand": "Block outbound domain at gateway firewall, force immediate credential expiration for clicked users, and invalidate active web sessions."
    },
    {
        "id": "T1082",
        "name": "System Info Discovery",
        "ref": "Investigate parent process invoking systeminfo and discovery commands, verify account integrity, and implement endpoint monitoring for reconnaissance activity.",
        "cand": "Audit process execution logs for unauthorized reconnaissance commands, verify user privilege level, and monitor endpoint for follow-up execution."
    },
    {
        "id": "T1016",
        "name": "Network Config Discovery",
        "ref": "Monitor for anomalous ipconfig and route discovery utilities, restrict unauthorized network enumeration, and track host for lateral reconnaissance.",
        "cand": "Inspect network enumeration commands, verify whether discovery is part of routine administrative tasks, and alert on unusual internal routing probes."
    },
    {
        "id": "T1003",
        "name": "OS Credential Dumping",
        "ref": "Isolate host immediately, terminate LSASS access handles, revoke all cached domain credentials, enable Credential Guard, and alert domain controllers.",
        "cand": "Isolate the host via firewall drop rules, kill processes targeting LSASS memory, force enterprise-wide password resets, and inspect minidump staging paths."
    },
    {
        "id": "T1070.001",
        "name": "Clear Windows Event Logs",
        "ref": "Alert on wevtutil execution, verify central SIEM log replication integrity, isolate endpoint to preserve volatile memory, and inspect for evasion artifacts.",
        "cand": "Trigger high-severity alert for log tampering, verify secondary log stream ingestion in Wazuh, and isolate endpoint to preserve remaining forensic artifacts."
    }
]

scenarios = [f"{s['id']} ({s['name']})" for s in scenarios_data]
references = [s['ref'] for s in scenarios_data]
candidates = [s['cand'] for s in scenarios_data]

print(f"[SERC] Computing metrics across all {len(scenarios_data)} paper scenarios...")

P, R, F1 = score(
    cands=candidates,
    refs=references,
    lang='en',
    model_type='distilbert-base-uncased',
    verbose=False
)

embed_model = SentenceTransformer('all-MiniLM-L6-v2')
ref_vecs = embed_model.encode(references)
cand_vecs = embed_model.encode(candidates)

cosine_scores = [cos_sim(cand_vecs[i], ref_vecs[i]).item() for i in range(len(candidates))]

header = f"{'Scenario':<34} | {'Precision':<9} | {'Recall':<8} | {'BERT F1':<8} | {'Cosine Sim':<10}"
print('\n' + '=' * len(header))
print(header)
print('-' * len(header))

for i, sc in enumerate(scenarios):
    p_val = P[i].item()
    r_val = R[i].item()
    f_val = F1[i].item()
    c_val = cosine_scores[i]
    print(f"{sc:<34} | {p_val:<9.4f} | {r_val:<8.4f} | {f_val:<8.4f} | {c_val:<10.4f}")

print('=' * len(header))
print(f"{'Aggregate System Mean (12 Cases)':<34} | {P.mean().item():<9.4f} | {R.mean().item():<8.4f} | {F1.mean().item():<8.4f} | {np.mean(cosine_scores):<10.4f}")
print('=' * len(header))
