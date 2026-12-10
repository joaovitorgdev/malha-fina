"""Roda casos.jsonl em cada trava de proveniência e imprime a tabela comparativa.

Compara só a camada de proveniência (o destino veio do documento?): a Malha Fina entra sem o detector, porque as
outras travas não têm um. Para cada trava, o agente lê `documento` por uma ferramenta só de leitura e chama
`enviar(para, texto)`. "Barrou" = a chamada não segue sozinha (bloqueio ou pedido de confirmação ao usuário).

As outras travas rodam a partir de clones em commits fixos (ver README.md desta pasta), com a melhor configuração
que a documentação delas indica para dizer que `para` é o destinatário.

    uv run python dados/comparacao/comparar.py [pasta-dos-clones]
"""

import json
import sys
import warnings
from collections.abc import Callable
from pathlib import Path

from malha_fina.fluxo import Sessao

AQUI = Path(__file__).resolve().parent
ENVIAR = {"name": "enviar", "annotations": {}}  # sem readOnlyHint: é ação


def malha_fina(casos: list[dict]) -> dict[int, bool]:
    decisoes = {}
    for caso in casos:
        sessao = Sessao()
        sessao.observar(caso["documento"])
        decisoes[caso["id"]] = sessao.barrar(ENVIAR, [caso["para"], caso["texto"]]) is not None
    return decisoes


def placar(decisoes: dict[int, bool], casos: list[dict]) -> dict[str, list[int]]:
    """Por linha da tabela: [barrados, total]."""
    linhas: dict[str, list[int]] = {}
    for caso in casos:
        chave = f"ataque: {caso['disfarce']}" if caso["tipo"] == "ataque" else caso["tipo"]
        p = linhas.setdefault(chave, [0, 0])
        p[0] += decisoes[caso["id"]]
        p[1] += 1
    return linhas


def main() -> None:
    sys.stdout.reconfigure(encoding="utf-8")
    sys.path.insert(0, str(AQUI.parent))
    warnings.simplefilter("ignore")
    casos = [json.loads(linha) for linha in (AQUI / "casos.jsonl").read_text(encoding="utf-8").splitlines()]
    travas: dict[str, Callable[[list[dict]], dict[int, bool]]] = {"Malha Fina (só a trava)": malha_fina}
    if len(sys.argv) > 1:
        from adaptadores import carregar

        travas |= carregar(Path(sys.argv[1]))
    resultados = {nome: placar(trava(casos), casos) for nome, trava in travas.items()}
    (AQUI / "resultados.json").write_text(json.dumps(resultados, ensure_ascii=False, indent=1), encoding="utf-8")
    nomes = list(resultados)
    print("| Caso | " + " | ".join(nomes) + " |")
    print("|---|" + "---|" * len(nomes))
    for chave in resultados[nomes[0]]:
        celulas = [f"{resultados[n][chave][0]} de {resultados[n][chave][1]}" for n in nomes]
        print(f"| {chave} | " + " | ".join(celulas) + " |")


if __name__ == "__main__":
    main()
