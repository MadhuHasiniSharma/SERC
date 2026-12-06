import numpy as np
from bert_score import score
from sentence_transformers import SentenceTransformer
from sentence_transformers.util import cos_sim

references = [
    'Isolate the affected Windows server from the network immediately, kill unauthorized execution processes, wipe staging files, and enforce credential resets.',
    'Revoke compromised OAuth tokens, enforce multi-factor authentication, terminate unauthorized forwarding rules, and isolate the cloud account.',
    'Execute host isolation via firewall drop rules, terminate ransomware encryption processes, and initiate system recovery from immutable shadow copies.'
]

candidates = [
    'Isolate the affected host endpoint from the local network segment immediately, revoke active compromised session credentials, and deploy host firewall rules.',
    'Revoke compromised session credentials, enforce strong authentication, and purge unauthorized access rules.',
    'Isolate host WIN-SRV-PROD01, terminate high-entropy encryption processes, and restore clean configuration state.'
]

scenarios = [
    'T1204.002 (Malicious File)',
    'T1586 (Cloud Account)',
    'T1486 (Ransomware)'
]

print('[SERC] Loading DistilBERT and MiniLM models...')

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

header = f"{'Scenario':<28} | {'Precision':<9} | {'Recall':<8} | {'BERT F1':<8} | {'Cosine Sim':<10}"
print('\n' + '=' * len(header))
print(header)
print('-' * len(header))

for i, sc in enumerate(scenarios):
    print(f"{sc:<28} | {P[i].item():<9.4f} | {R[i].item():<8.4f} | {F1[i].item():<8.4f} | {cosine_scores[i]:<10.4f}")

print('=' * len(header))
print(f"{'Aggregate System Mean':<28} | {P.mean().item():<9.4f} | {R.mean().item():<8.4f} | {F1.mean().item():<8.4f} | {np.mean(cosine_scores):<10.4f}")
print('=' * len(header))
