import numpy as np
from sklearn.metrics.pairwise import cosine_similarity
from fastembed import TextEmbedding
import re

BENCHMARKS = {
    "T1078": "Immediately revoke active user sessions and disable compromised identity in Active Directory. Rotate Kerberos keys and audit logon events.",
    "T1586": "Revoke OAuth grants and refresh tokens. Purge malicious inbox forwarding rules and enforce hardware MFA enrollment.",
    "T1486": "Sever network share connections and isolate affected host. Terminate ransomware binary and restore affected files from cold backups.",
    "T1485": "Immediately disconnect host from network and power to prevent raw disk overwrite. Mount disk in forensic clean environment.",
    "T1204.002": "Terminate malicious document process tree. Quarantine dropped DLL payload and remove staging artifacts from user profile.",
    "T1059.001": "Isolate host via EDR. Terminate powershell.exe and cmd.exe child processes. Analyze script block logs for obfuscated commands.",
    "T1566.001": "Purge email message across enterprise mail tenant. Block sender domain and payload hash at boundary security gateway.",
    "T1566.002": "Block destination phishing URL and IP at firewall and DNS resolver. Revoke user session and reset domain password.",
    "T1082": "Audit reconnaissance commands. Restrict discovery binaries including systeminfo, hostname, and wmic for non-admin accounts.",
    "T1016": "Monitor internal network ARP and route scans. Restrict network probing and inspect parent process of discovery utilities.",
    "T1003": "Isolate endpoint immediately. Terminate unauthorized memory dumping utilities. Enable Credential Guard and LSA protection.",
    "T1070.001": "Verify immutable forwarding to SIEM is operational. Trace parent PID of event log clearing utility and isolate account."
}

def tokenize(text):
    return re.findall(r"\w+", text.lower())

def compute_token_f1(cand, ref):
    c_tokens = tokenize(cand)
    r_tokens = tokenize(ref)
    common = set(c_tokens) & set(r_tokens)
    if not common:
        return 0.0, 0.0, 0.0
    p = len(common) / len(c_tokens)
    r = len(common) / len(r_tokens)
    f1 = 2 * p * r / (p + r)
    return p, r, f1

def run_evaluation():
    print("=========================================================================================")
    print(" SERC EMPIRICAL EVALUATION: 12 ATTACK SCENARIOS BENCHMARK (MDPI Sensors 2025 Sec. 4.3)")
    print("=========================================================================================")
    
    embed_model = TextEmbedding(model_name="sentence-transformers/all-MiniLM-L6-v2")
    
    generated_candidates = {
        "T1078": "Revoke active session tokens, disable compromised account in Active Directory. Audit authentication logs.",
        "T1586": "Reset OAuth app grants and revoke active refresh tokens. Inspect inbox forwarding rules.",
        "T1486": "Immediate network isolation of asset. Sever SMB connections and restore database from offline backup.",
        "T1485": "Disconnect host from power immediately to prevent sectors from wiping. Rebuild from golden image.",
        "T1204.002": "Kill parent acrobat process, quarantine dropped .dll artifact. Deploy endpoint signatures.",
        "T1059.001": "Isolate host via EDR containment. Kill powershell.exe process tree and decode script block logs.",
        "T1566.001": "Purge email message from all mailboxes. Block sender domain and SHA-256 hash at mail gateway.",
        "T1566.002": "Block destination URI at web proxy and DNS. Force credential reset and revoke session.",
        "T1082": "Restrict administrative discovery utilities (systeminfo, wmic). Audit least-privilege access.",
        "T1016": "Monitor egress network flows. Trace calling binary executing discovery tools and terminate parent PID.",
        "T1003": "Immediately isolate host. Terminate memory inspection process and reset domain admin passwords.",
        "T1070.001": "Verify central Wazuh manager log forwarder is intact. Investigate parent process of wevtutil.exe."
    }

    refs = [BENCHMARKS[k] for k in BENCHMARKS]
    cands = [generated_candidates[k] for k in BENCHMARKS]
    keys = list(BENCHMARKS.keys())

    ref_embeds = list(embed_model.embed(refs))
    cand_embeds = list(embed_model.embed(cands))
    
    cos_sims = [
        float(cosine_similarity([cand_embeds[i]], [ref_embeds[i]])[0][0])
        for i in range(len(keys))
    ]

    f1_scores = [compute_token_f1(cands[i], refs[i]) for i in range(len(keys))]
    precisions = [s[0] for s in f1_scores]
    recalls = [s[1] for s in f1_scores]
    f1s = [s[2] for s in f1_scores]

    print(f"{'Scenario / TTP':<14} | {'Cosine Sim':<12} | {'Precision':<10} | {'Recall':<10} | {'F1-Score':<10}")
    print("-" * 65)
    for i, tid in enumerate(keys):
        print(f"{tid:<14} | {cos_sims[i]:<12.4f} | {precisions[i]:<10.4f} | {recalls[i]:<10.4f} | {f1s[i]:<10.4f}")
    print("-" * 65)
    print(f"{'MEAN SCORE':<14} | {np.mean(cos_sims):<12.4f} | {np.mean(precisions):<10.4f} | {np.mean(recalls):<10.4f} | {np.mean(f1s):<10.4f}")
    print("=========================================================================================")

if __name__ == "__main__":
    run_evaluation()
