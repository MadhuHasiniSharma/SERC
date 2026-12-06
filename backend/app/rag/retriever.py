import os
from qdrant_client import QdrantClient
from fastembed import TextEmbedding

QDRANT_URL = os.getenv("QDRANT_URL", "").rstrip("/")
QDRANT_API_KEY = os.getenv("QDRANT_API_KEY") or None
QDRANT_HOST = os.getenv("QDRANT_HOST", "localhost")
QDRANT_PORT = int(os.getenv("QDRANT_PORT", "6333"))

if QDRANT_URL:
    client = QdrantClient(url=QDRANT_URL, api_key=QDRANT_API_KEY, check_compatibility=False)
else:
    client = QdrantClient(host=QDRANT_HOST, port=QDRANT_PORT, check_compatibility=False)

embed_model = TextEmbedding(model_name="sentence-transformers/all-MiniLM-L6-v2")

def query_collection(collection_name: str, query: str, top_k: int = 2):
    try:
        embeddings = list(embed_model.embed([query]))
        if not embeddings:
            return []
        vector = embeddings[0].tolist()
        res = client.query_points(
            collection_name=collection_name,
            query=vector,
            limit=top_k
        )
        return [p.payload for p in res.points if p.payload]
    except Exception as e:
        print(f"[RAG Error in {collection_name}]: {e}")
        return []

def get_triple_context(query: str, technique_id: str):
    mitre_hits = query_collection("mitre_knowledge", f"{technique_id} {query}", top_k=2)
    nist_hits = query_collection("nist_knowledge", query, top_k=2)
    ir_hits = query_collection("general_ir_knowledge", query, top_k=2)
    return {
        "context_mitre": mitre_hits,
        "context_nist": nist_hits,
        "context_general": ir_hits
    }

def search_security_knowledge(query: str, top_k: int = 3):
    results = []
    for col in ["mitre_knowledge", "general_ir_knowledge", "nist_knowledge"]:
        hits = query_collection(col, query, top_k=top_k)
        for h in hits:
            if col == "mitre_knowledge":
                h["source"] = "mitre_attack"
            elif col == "general_ir_knowledge":
                h["source"] = "ir_playbook"
            elif col == "nist_knowledge":
                h["source"] = "nist_csf"
            results.append(h)
    return results[:top_k]