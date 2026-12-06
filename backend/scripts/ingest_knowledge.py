import json
import os
import sys
from qdrant_client import QdrantClient
from qdrant_client.http import models
from fastembed import TextEmbedding

# 1. Connect to Qdrant & Embedding Engine
QDRANT_HOST = os.getenv("QDRANT_HOST", "localhost")
QDRANT_PORT = int(os.getenv("QDRANT_PORT", "6333"))
COLLECTION_NAME = "serc_knowledge_base"

print(f"Connecting to Qdrant at {QDRANT_HOST}:{QDRANT_PORT}...")
client = QdrantClient(host=QDRANT_HOST, port=QDRANT_PORT, check_compatibility=False)

print("Loading FastEmbed model: sentence-transformers/all-MiniLM-L6-v2...")
embed_model = TextEmbedding(model_name="sentence-transformers/all-MiniLM-L6-v2")
VECTOR_SIZE = 384

# 2. Reset / Initialize Collection
if client.collection_exists(COLLECTION_NAME):
    print(f"Collection '{COLLECTION_NAME}' already exists. Recreating...")
    client.delete_collection(COLLECTION_NAME)

client.create_collection(
    collection_name=COLLECTION_NAME,
    vectors_config=models.VectorParams(
        size=VECTOR_SIZE,
        distance=models.Distance.COSINE
    )
)
print(f"Collection '{COLLECTION_NAME}' initialized (Vector size: {VECTOR_SIZE}).")

documents = []
point_id = 1

# 3. Ingest MITRE ATT&CK Enterprise
mitre_file = r"D:\SERC\data\mitre\enterprise-attack.json"
if os.path.exists(mitre_file):
    print(f"Parsing MITRE ATT&CK STIX data from {mitre_file}...")
    with open(mitre_file, "r", encoding="utf-8-sig") as f:
        stix_data = json.load(f)

    for obj in stix_data.get("objects", []):
        if obj.get("type") == "attack-pattern" and not obj.get("revoked", False):
            tech_id = None
            for ref in obj.get("external_references", []):
                if ref.get("source_name") == "mitre-attack":
                    tech_id = ref.get("external_id")
                    break

            name = obj.get("name", "Unknown Technique")
            desc = obj.get("description", "")
            tactics = [phase.get("phase_name") for phase in obj.get("kill_chain_phases", []) if phase.get("kill_chain_name") == "mitre-attack"]

            content_text = f"MITRE Technique {tech_id}: {name}. Tactics: {', '.join(tactics)}. Description: {desc[:1000]}"
            documents.append({
                "id": point_id,
                "text": content_text,
                "payload": {
                    "source": "mitre_attack",
                    "technique_id": tech_id,
                    "name": name,
                    "tactics": tactics,
                    "description": desc[:1500]
                }
            })
            point_id += 1
    print(f"Parsed {len(documents)} MITRE techniques.")
else:
    print(f"Warning: {mitre_file} not found.")

# 4. Ingest NIST CSF 2.0
nist_file = r"D:\SERC\data\nist\nist_csf_2.0.json"
if os.path.exists(nist_file):
    print(f"Parsing NIST CSF 2.0 data from {nist_file}...")
    with open(nist_file, "r", encoding="utf-8-sig") as f:
        nist_data = json.load(f)

    for item in nist_data:
        func = item.get("function")
        cat_id = item.get("category_id")
        cat_name = item.get("category")
        desc = item.get("description")
        content_text = f"NIST CSF {func} ({cat_id} - {cat_name}): {desc}"
        documents.append({
            "id": point_id,
            "text": content_text,
            "payload": {
                "source": "nist_csf_2.0",
                "function": func,
                "category_id": cat_id,
                "category_name": cat_name,
                "description": desc
            }
        })
        point_id += 1
    print(f"Total documents after NIST: {len(documents)}")

# 5. Ingest Incident Response Playbooks
playbook_file = r"D:\SERC\data\playbooks\ir_playbooks.json"
if os.path.exists(playbook_file):
    print(f"Parsing IR Playbooks from {playbook_file}...")
    with open(playbook_file, "r", encoding="utf-8-sig") as f:
        playbooks = json.load(f)

    for pb in playbooks:
        incident = pb.get("incident_type")
        mitre_tech = pb.get("mitre_technique")
        containment = " ".join(pb.get("containment_steps", []))
        eradication = " ".join(pb.get("eradication_steps", []))
        recovery = " ".join(pb.get("recovery_steps", []))

        content_text = f"Incident Response Playbook for {incident} (MITRE {mitre_tech}). Containment: {containment} Eradication: {eradication} Recovery: {recovery}"
        documents.append({
            "id": point_id,
            "text": content_text,
            "payload": {
                "source": "ir_playbook",
                "incident_type": incident,
                "mitre_technique": mitre_tech,
                "containment_steps": pb.get("containment_steps", []),
                "eradication_steps": pb.get("eradication_steps", []),
                "recovery_steps": pb.get("recovery_steps", [])
            }
        })
        point_id += 1
    print(f"Total documents to ingest: {len(documents)}")

# 6. Batch Embed and Upload to Qdrant using FastEmbed
BATCH_SIZE = 128
print(f"Embedding and uploading {len(documents)} documents in batches of {BATCH_SIZE}...")

for i in range(0, len(documents), BATCH_SIZE):
    batch = documents[i:i + BATCH_SIZE]
    texts = [doc["text"] for doc in batch]
    embeddings = list(embed_model.embed(texts))

    points = [
        models.PointStruct(
            id=doc["id"],
            vector=emb.tolist(),
            payload=doc["payload"]
        )
        for doc, emb in zip(batch, embeddings)
    ]

    client.upsert(collection_name=COLLECTION_NAME, points=points)
    print(f"Indexed points {i + 1} to {min(i + BATCH_SIZE, len(documents))}...")

print(f"\nIngestion Complete! '{COLLECTION_NAME}' is successfully populated in Qdrant.")
