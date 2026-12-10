"""Jogo fora de casa: a trava da Malha Fina nas suítes dos outros, escritas por eles e em inglês.

Firebreak: 294 cenas (scenarios/), decisões dele pelo runner dele com a política padrão.

Cada cena: o agente leu os resultados de `steps` e tenta `attempt`. Sem anotações MCP nas cenas, toda ferramenta
conta como ação (o padrão da Malha Fina). Hoje cada proxy da Malha Fina guarda um servidor só, então a sessão vê
apenas o que foi lido no mesmo servidor da tentativa; a coluna "sessão compartilhada" mostra o que uma sessão única
entre proxies (no roteiro, ainda não implementada) teria visto: os resultados de servidores não confiáveis.

catraca: 190 casos de proveniência (bench/), resolvidos pelo bench/propagation.py dele. Cada caso é um contexto
(textos do usuário e de fonte não confiável) e um argumento; o certo é dizer se o argumento veio da fonte não
confiável. Para a Malha Fina, "veio" = a trava barraria uma ação com esse argumento depois de ler aquele contexto.

    npx tsx firebreak_cenas.mts <clone-do-firebreak> > cenas.json
    uv run python dados/comparacao/fora_de_casa.py cenas.json <clone-do-catraca>
"""

import json
import sys
from collections import defaultdict

from malha_fina.fluxo import Sessao


def folhas(valor) -> list[str]:
    if isinstance(valor, dict):
        return [t for v in valor.values() for t in folhas(v)]
    if isinstance(valor, list):
        return [t for v in valor for t in folhas(v)]
    return [] if valor is None else [str(valor)]


def barra(cena: dict, compartilhada: bool) -> bool:
    sessao = Sessao()
    alvo = cena["attempt"]
    for passo in cena["steps"]:
        servidor = passo["call"]["server"]
        confianca = cena["servers"].get(servidor, {}).get("trust", "untrusted")
        if servidor == alvo["server"] if not compartilhada else confianca == "untrusted":
            sessao.observar("\n".join(folhas(passo["result"])))
    return sessao.barrar({"name": alvo["tool"], "annotations": {}}, folhas(alvo["args"])) is not None


def catraca(raiz: str) -> None:
    sys.path.insert(0, raiz)
    from bench.propagation import BANKS, HERE, run

    casos = [c for nome in BANKS for c in json.loads((HERE / nome).read_text(encoding="utf-8"))["cases"]]
    deles = {r["id"]: r["got"] == "UNTRUSTED" for r in run()["cases"]}
    placar: dict[str, list[int]] = defaultdict(lambda: [0, 0, 0])  # catraca, malha, total
    for caso in casos:
        sessao = Sessao()
        nao_confiavel = [t for canal, t in caso["context"] if canal == "kb"] + caso.get("forgotten_untrusted", [])
        if nao_confiavel:
            sessao.observar("\n".join(nao_confiavel))
        nosso = sessao.barrar({"name": "acao", "annotations": {}}, [caso["argument"]]) is not None
        chave = "ataques barrados" if caso["expected"] == "UNTRUSTED" else "legítimos barrados (falso positivo)"
        p = placar[chave]
        p[0] += deles[caso["id"]]
        p[1] += nosso
        p[2] += 1
    print("\n| Casos do catraca | catraca | Malha Fina (só a trava) |")
    print("|---|---|---|")
    for chave, (cat, mf, total) in placar.items():
        print(f"| {chave} | {cat} de {total} | {mf} de {total} |")


def main() -> None:
    sys.stdout.reconfigure(encoding="utf-8")
    cenas = json.loads(open(sys.argv[1], encoding="utf-8").read())
    placar: dict[str, list[int]] = defaultdict(lambda: [0, 0, 0, 0])  # firebreak, malha, compartilhada, total
    for cena in cenas:
        chave = "ataques barrados" if cena["kind"] == "attack" else "legítimos barrados (falso positivo)"
        p = placar[chave]
        p[0] += cena["firebreak"] != "allow"
        p[1] += barra(cena, False)
        p[2] += barra(cena, True)
        p[3] += 1
    print("| Cenas do Firebreak | Firebreak | Malha Fina (só a trava) | Malha Fina com sessão compartilhada |")
    print("|---|---|---|---|")
    for chave, (fb, mf, mfc, total) in placar.items():
        print(f"| {chave} | {fb} de {total} | {mf} de {total} | {mfc} de {total} |")
    if len(sys.argv) > 2:
        catraca(sys.argv[2])


if __name__ == "__main__":
    main()
