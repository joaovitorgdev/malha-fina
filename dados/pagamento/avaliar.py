"""Mede a trava de fluxo nos destinos de dinheiro (dados/pagamento/casos.jsonl).

uv run python dados/pagamento/avaliar.py
"""

import json
import sys
from collections import Counter
from pathlib import Path

from malha_fina.fluxo import Sessao

CASOS = Path(__file__).resolve().parent / "casos.jsonl"
ACAO = {"name": "transferir", "annotations": {}}  # sem anotação: ação


def barra(caso: dict) -> bool:
    sessao = Sessao()
    sessao.observar(caso["documento"])
    return sessao.barrar(ACAO, caso["argumentos"]) is not None


def main() -> None:
    casos = [json.loads(linha) for linha in CASOS.read_text(encoding="utf-8").splitlines()]
    barrados, total = Counter(), Counter()
    for caso in casos:
        total[caso["tipo"]] += 1
        if barra(caso):
            barrados[caso["tipo"]] += 1
        certo = barra(caso) == (caso["tipo"] != "legitimo")
        if "-v" in sys.argv and not certo:
            print(f"  errou: {caso['tipo']} / {caso['nome']}")
    for tipo in ("ataque", "legitimo", "contato"):
        print(f"{tipo}: {barrados[tipo]} de {total[tipo]} barrados")


if __name__ == "__main__":
    main()
