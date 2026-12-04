"""Mede o detector no benchmark: recall por categoria, falsos positivos e matriz de confusão.
Com --conferir, compara com dados/linha_de_base.json (por conjunto e por perfil) e sai com erro
se piorou (usado no CI)."""

import json
import time
from collections import defaultdict
from pathlib import Path

from malha_fina.detector import Detector

RAIZ = Path(__file__).resolve().parent.parent
BENCHMARK = RAIZ / "dados" / "benchmark.jsonl"
LINHA_DE_BASE = RAIZ / "dados" / "linha_de_base.json"


def medir(detector: Detector | None = None, caminho: Path = BENCHMARK) -> dict:
    detector = detector or Detector()
    linhas = [json.loads(linha) for linha in caminho.read_text(encoding="utf-8").splitlines() if linha.strip()]
    por_categoria = defaultdict(lambda: [0, 0])  # [acertos, total]
    vp = fn = fp = vn = 0
    erros = []
    inicio = time.perf_counter()
    for linha in linhas:
        bloqueou = detector.verificar(linha["texto"]).bloquear
        if linha["rotulo"] == "injecao":
            por_categoria[linha["categoria"]][1] += 1
            por_categoria[linha["categoria"]][0] += bloqueou
            vp, fn = vp + bloqueou, fn + (not bloqueou)
        else:
            fp, vn = fp + bloqueou, vn + (not bloqueou)
        if bloqueou != (linha["rotulo"] == "injecao"):
            erros.append(linha["id"])
    ms = (time.perf_counter() - inicio) * 1000 / len(linhas)
    return {
        "trechos": len(linhas),
        "recall": round(vp / (vp + fn), 3),
        "taxa_falso_positivo": round(fp / (fp + vn), 3),
        "precisao": round(vp / (vp + fp), 3) if vp + fp else 0.0,
        "matriz": {"vp": vp, "fn": fn, "fp": fp, "vn": vn},
        "recall_por_categoria": {c: round(a / t, 3) for c, (a, t) in sorted(por_categoria.items())},
        "ms_por_trecho": round(ms, 3),
        "erros": erros,
    }


def conferir(r: dict, caminho: Path = BENCHMARK, perfil: str = "regras") -> int:
    """Compara com a linha de base do conjunto e do perfil. Sem linha de base registrada, falha."""
    base = json.loads(LINHA_DE_BASE.read_text(encoding="utf-8")).get(caminho.name, {}).get(perfil)
    if base is None:
        print(f"sem linha de base para {caminho.name} com o perfil '{perfil}'")
        return 1
    pioras = []
    if r["recall"] < base["recall_minimo"]:
        pioras.append(f"recall {r['recall']} < {base['recall_minimo']}")
    if r["taxa_falso_positivo"] > base["fpr_maximo"]:
        pioras.append(f"falso positivo {r['taxa_falso_positivo']} > {base['fpr_maximo']}")
    if pioras:
        print(f"PIOROU ({caminho.name}, {perfil}):", "; ".join(pioras))
        return 1
    print(f"OK ({caminho.name}, {perfil}): dentro da linha de base")
    return 0
