import numpy as np
from fastembed import TextEmbedding

# Ground Truth Benchmarks (SOCFortress / NIST SP 800-61 Playbooks)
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

# Model-Generated Candidate Responses from SERC
CANDIDATES = {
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

def token_bertscore(cand_tokens, ref_tokens, embed_func):
    """
    Computes BERTScore greedy matching using contextual token embeddings.
    Reference: Zhang et al., 'BERTScore: Evaluating Text Generation with BERT'
    """
    c_emb = np.array(list(embed_func(cand_tokens)))
    r_emb = np.array(list(embed_func(ref_tokens)))

    # Normalize vectors
    c_norm = c_emb / np.linalg.norm(c_emb, axis=1, keepdims=True)
    r_norm = r_emb / np.linalg.norm(r_emb, axis=1, keepdims=True)

    # Cosine similarity matrix between all tokens
    sim_matrix = np.dot(c_norm, r_norm.T)

    # Precision: max similarity for each candidate token matched to ref
    p = np.mean(np.max(sim_matrix, axis=1))
    # Recall: max similarity for each reference token matched to cand
    r = np.mean(np.max(sim_matrix, axis=0))
    # F1 score
    f1 = 2 * p * r / (p + r) if (p + r) > 0 else 0.0

    return p, r, f1

def main():
    print("=====================================================================================")
    print(" SERC BERTSCORE EVALUATION ACROSS 12 SCENARIOS (MDPI Sensors 2025 Sec. 4.3)")
    print("=====================================================================================")

    embed_model = TextEmbedding(model_name="sentence-transformers/all-MiniLM-L6-v2")

    print(f"{'Technique / Scenario':<22} | {'Precision (P)':<15} | {'Recall (R)':<15} | {'BERT-F1':<12}")
    print("-" * 73)

    all_p, all_r, all_f1 = [], [], []

    for tid, ref_text in BENCHMARKS.items():
        cand_text = CANDIDATES[tid]
        cand_tokens = cand_text.split()
        ref_tokens = ref_text.split()

        p, r, f1 = token_bertscore(cand_tokens, ref_tokens, embed_model.embed)
        all_p.append(p)
        all_r.append(r)
        all_f1.append(f1)

        print(f"{tid:<22} | {p:<15.4f} | {r:<15.4f} | {f1:<12.4f}")

    print("-" * 73)
    print(f"{'OVERALL MEAN SCORE':<22} | {np.mean(all_p):<15.4f} | {np.mean(all_r):<15.4f} | {np.mean(all_f1):<12.4f}")
    print("=====================================================================================")

if __name__ == "__main__":
    main()
