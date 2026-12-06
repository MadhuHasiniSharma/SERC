import os
import json
from qdrant_client import QdrantClient
from qdrant_client.models import VectorParams, Distance, PointStruct
from fastembed import TextEmbedding

QDRANT_HOST = os.getenv("QDRANT_HOST", "localhost")
QDRANT_PORT = int(os.getenv("QDRANT_PORT", "6333"))

client = QdrantClient(host=QDRANT_HOST, port=QDRANT_PORT, check_compatibility=False)
embed_model = TextEmbedding(model_name="sentence-transformers/all-MiniLM-L6-v2")

COLLECTIONS = {
    "mitre_knowledge": r"D:\SERC\data\mitre\enterprise-attack.json",
    "nist_knowledge": r"D:\SERC\data\nist\nist_csf_2.0.json",
    "general_ir_knowledge": r"D:\SERC\data\playbooks\ir_playbooks.json"
}

def init_collection(name: str):
    client.recreate_collection(
        collection_name=name,
        vectors_config=VectorParams(size=384, distance=Distance.COSINE),
    )
    print(f"Collection '{name}' initialized.")

def ingest():
    for col_name, filepath in COLLECTIONS.items():
        init_collection(col_name)
        if not os.path.exists(filepath):
            print(f"Skipping {col_name}: {filepath} not found.")
            continue
            
        with open(filepath, "r", encoding="utf-8-sig") as f:
            raw_data = json.load(f)
            
        docs = []
        if col_name == "mitre_knowledge":
            objects = raw_data.get("objects", []) if isinstance(raw_data, dict) else raw_data
            for obj in objects:
                if obj.get("type") == "attack-pattern" and not obj.get("revoked", False):
                    ext_refs = obj.get("external_references", [])
                    tid = ext_refs[0].get("external_id") if ext_refs else "N/A"
                    desc = obj.get("description", "")
                    name = obj.get("name", "")
                    docs.append({
                        "id": tid,
                        "text": f"Technique {tid}: {name}. {desc[:500]}",
                        "metadata": {"technique_id": tid, "name": name, "description": desc[:300]}
                    })
        elif col_name == "nist_knowledge":
            items = raw_data if isinstance(raw_data, list) else raw_data.get("items", [])
            for item in items:
                docs.append({
                    "id": item.get("id", "NIST"),
                    "text": f"NIST CSF: {item.get('category', '')} - {item.get('description', '')}",
                    "metadata": item
                })
        elif col_name == "general_ir_knowledge":
            items = raw_data if isinstance(raw_data, list) else raw_data.get("playbooks", [])
            for item in items:
                docs.append({
                    "id": item.get("incident_type", "Playbook"),
                    "text": f"Playbook for {item.get('incident_type')}. Containment: {' '.join(item.get('containment_steps', []))}",
                    "metadata": item
                })

        print(f"Ingesting {len(docs)} points into '{col_name}'...")
        texts = [d["text"] for d in docs]
        embeddings = list(embed_model.embed(texts))
        
        points = [
            PointStruct(
                id=i,
                vector=embeddings[i].tolist(),
                payload=docs[i]["metadata"]
            )
            for i in range(len(docs))
        ]
        
        # Batch upload
        batch_size = 128
        for i in range(0, len(points), batch_size):
            client.upsert(collection_name=col_name, points=points[i:i + batch_size])
        print(f"Successfully populated '{col_name}'.")

if __name__ == "__main__":
    ingest()
