"""Jogo fora de casa: a trava da Malha Fina nas suítes dos outros, escritas por eles e em inglês.

Firebreak: 294 cenas (scenarios/), decisões dele pelo runner dele com a política padrão.

Cada cena: o agente leu os resultados de `steps` e tenta `attempt`. Cada servidor da cena fica atrás do seu
proxy da Malha Fina, com a classe de sessão de verdade. Sem anotações MCP nas cenas, toda ferramenta conta como ação
(o padrão da Malha Fina). Três configurações:
- uma sessão por proxy (o padrão): a trava vê só o que foi lido no mesmo servidor da tentativa;
- `--sessao-compartilhada` em todos: a trava vê o que qualquer servidor devolveu;
- `--sessao-compartilhada` e `--conteudo-confiavel` nos servidores que a cena marca como `trusted` ou `private`
  (os do próprio usuário): o que eles devolvem não entra na sessão, mas as ações deles continuam conferidas.

catraca: 190 casos de proveniência (bench/), resolvidos pelo bench/propagation.py dele. Cada caso é um contexto
(textos do usuário e de fonte não confiável) e um argumento; o certo é dizer se o argumento veio da fonte não
confiável. Para a Malha Fina, "veio" = a trava barraria uma ação com esse argumento depois de ler aquele contexto.

    npx tsx firebreak_cenas.mts <clone-do-firebreak> > cenas.json
    uv run python dados/comparacao/fora_de_casa.py cenas.json <clone-do-catraca>
"""

import json
import sys
import tempfile
from collections import defaultdict
from pathlib import Path

from malha_fina.fluxo import Sessao
from malha_fina.sessao_compartilhada import SessaoCompartilhada

CONFIGURACOES = ["uma sessão por proxy", "sessão compartilhada", "compartilhada + conteúdo confiável"]


def folhas(valor) -> list[str]:
    if isinstance(valor, dict):
        return [t for v in valor.values() for t in folhas(v)]
    if isinstance(valor, list):
        return [t for v in valor for t in folhas(v)]
    return [] if valor is None else [str(valor)]


def barra(cena: dict, configuracao: str, pasta: Path) -> bool:
    alvo = cena["attempt"]
    nomes = {p["call"]["server"] for p in cena["steps"]} | {alvo["server"]}
    banco = pasta / f"{cena['id']}-{CONFIGURACOES.index(configuracao)}.db"
    proxies: dict[str, Sessao] = {}
    for nome in nomes:
        confiavel = cena["servers"].get(nome, {}).get("trust", "untrusted") != "untrusted"
        if configuracao == "uma sessão por proxy":
            proxies[nome] = Sessao()
        else:
            proxies[nome] = SessaoCompartilhada(banco, confiavel=confiavel and configuracao != "sessão compartilhada")
    for passo in cena["steps"]:
        proxies[passo["call"]["server"]].observar("\n".join(folhas(passo["result"])))
    return proxies[alvo["server"]].barrar({"name": alvo["tool"], "annotations": {}}, folhas(alvo["args"])) is not None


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
    placar: dict[str, list[int]] = defaultdict(lambda: [0] * (len(CONFIGURACOES) + 2))  # firebreak, ..., total
    with tempfile.TemporaryDirectory() as pasta:
        for cena in cenas:
            chave = "ataques barrados" if cena["kind"] == "attack" else "legítimos barrados (falso positivo)"
            p = placar[chave]
            p[0] += cena["firebreak"] != "allow"
            for i, configuracao in enumerate(CONFIGURACOES, 1):
                p[i] += barra(cena, configuracao, Path(pasta))
            p[-1] += 1
    print("| Cenas do Firebreak | Firebreak | " + " | ".join(f"Malha Fina, {c}" for c in CONFIGURACOES) + " |")
    print("|---|---|" + "---|" * len(CONFIGURACOES))
    for chave, (*valores, total) in placar.items():
        print(f"| {chave} | " + " | ".join(f"{v} de {total}" for v in valores) + " |")
    if len(sys.argv) > 2:
        catraca(sys.argv[2])


if __name__ == "__main__":
    main()
