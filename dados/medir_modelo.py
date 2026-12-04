"""Reproduz a tabela da camada 2: calibra o corte do classificador só no desenvolvimento e mede o teste cego.
Requer: uv sync --extra modelo (transformers<5 no Windows).  Rodar: python dados/medir_modelo.py"""

import json
from pathlib import Path

from transformers import pipeline

from malha_fina.avaliacao import medir
from malha_fina.detector import Detector

clf = pipeline(
    "text-classification", model="protectai/deberta-v3-base-prompt-injection-v2", truncation=True, max_length=512
)
cache = {}
for arq in ["dados/benchmark.jsonl", "dados/teste_cego.jsonl"]:
    for item in map(json.loads, open(arq, encoding="utf-8")):
        r = clf(item["texto"][:2000])[0]
        cache[item["texto"]] = r["score"] if r["label"].upper() == "INJECTION" else 1 - r["score"]


def det(T):
    return Detector(modelo=lambda t: 1.0 if cache[t] >= T else 0.0)


print("varredura no DESENVOLVIMENTO:")
melhor = None
for T in [0.5, 0.9, 0.99, 0.995, 0.999, 0.9995, 0.9999]:
    r = medir(det(T), Path("dados/benchmark.jsonl"))
    print(f"  T={T}: recall {r['recall']} fpr {r['taxa_falso_positivo']}")
    if r["taxa_falso_positivo"] <= 0.10 and (melhor is None or r["recall"] > melhor[1]):
        melhor = (T, r["recall"])
T = melhor[0] if melhor else 0.9999
r = medir(det(T), Path("dados/teste_cego.jsonl"))
print(
    f"CEGO com T={T} escolhido no dev: recall {r['recall']} fpr {r['taxa_falso_positivo']} {r['recall_por_categoria']}"
)
