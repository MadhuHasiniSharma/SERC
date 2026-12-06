from bert_score import score

references = [
    "Isolate the affected Windows server from the network immediately, kill unauthorized execution processes, wipe staging files, and enforce credential resets.",
    "Revoke compromised OAuth tokens, enforce multi-factor authentication, terminate unauthorized forwarding rules, and isolate the cloud account.",
    "Execute host isolation via firewall drop rules, terminate ransomware encryption processes, and initiate system recovery from immutable shadow copies."
]

candidates = [
    "Isolate the affected host endpoint from the local network segment immediately, revoke active compromised session credentials, and deploy host firewall rules.",
    "Revoke compromised session credentials, enforce strong authentication, and purge unauthorized access rules.",
    "Isolate host WIN-SRV-PROD01, terminate high-entropy encryption processes, and restore clean configuration state."
]

print('\n[SERC] Running BERTScore Evaluation...\n')

P, R, F1 = score(
    cands=candidates,
    refs=references,
    lang='en',
    model_type='distilbert-base-uncased',
    verbose=False
)

scenarios = ['T1204.002 (Malicious File)', 'T1586 (Cloud Account)', 'T1486 (Ransomware)']

for idx, name in enumerate(scenarios):
    print(f'=== Scenario: {name} ===')
    print(f'Precision: {P[idx].item():.4f}')
    print(f'Recall:    {R[idx].item():.4f}')
    print(f'F1 Score:  {F1[idx].item():.4f}\n')

print('=' * 36)
print(f'Mean Precision: {P.mean().item():.4f}')
print(f'Mean Recall:    {R.mean().item():.4f}')
print(f'Mean F1 Score:  {F1.mean().item():.4f}')
print('=' * 36)
