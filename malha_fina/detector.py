"""Detector em camadas.

1. Regras PT-BR (sempre; grátis, ~0,2 ms por trecho).
2. Classificador local opcional (roda quando as regras não bloquearam).
3. Juiz LLM opcional (pago: só na faixa de dúvida).

As camadas extras só aumentam o risco; nunca derrubam um alerta das regras.
"""

from collections.abc import Callable, Iterator
from functools import reduce

from pydantic import BaseModel

from malha_fina.regras import Achado, avaliar

LIMIAR_BLOQUEIO = 0.5
LIMITE_TEXTO = 2_000_000  # caracteres por resposta
DUVIDA_A_PARTIR = 0.2  # entre isto e o limiar de bloqueio vale gastar com o juiz
JANELA, PASSO = 2000, 1500  # janelas sobrepostas: uma instrução não escapa por ficar no fim do documento


class Veredito(BaseModel):
    risco: float
    bloquear: bool
    categorias: list[str]
    achados: list[dict]
    camadas: list[str]


# Uma camada extra recebe o texto e devolve a probabilidade de injeção (0 a 1)
Camada = Callable[[str], float]


def combinar(achados: list[Achado]) -> float:
    """Risco final. Regras da mesma categoria costumam disparar juntas sobre a mesma frase (são correlacionadas):
    dentro de uma categoria vale o maior peso. Categorias diferentes são sinais distintos e se somam como
    'pelo menos um verdadeiro' (1 - produto dos complementos)."""
    por_categoria: dict[str, float] = {}
    for a in achados:
        por_categoria[a.categoria] = max(por_categoria.get(a.categoria, 0.0), a.peso)
    return 1 - reduce(lambda acc, p: acc * (1 - p), por_categoria.values(), 1.0)


def janelas(texto: str, tamanho: int = JANELA, passo: int = PASSO) -> Iterator[str]:
    """Fatias sobrepostas cobrindo o texto inteiro, para classificadores com contexto curto (512 tokens).
    Sem teto: o tamanho já é limitado por LIMITE_TEXTO. Com o classificador leve são ~1 ms por janela; com um
    transformer em CPU, ~80 ms, então respostas muito longas ficam lentas, mas nunca são lidas pela metade."""
    if len(texto) <= tamanho:
        yield texto
        return
    for inicio in range(0, len(texto) - tamanho + passo, passo):
        yield texto[inicio : inicio + tamanho]


class Detector:
    def __init__(self, modelo: Camada | None = None, juiz: Camada | None = None, limiar: float = LIMIAR_BLOQUEIO):
        self.modelo, self.juiz, self.limiar = modelo, juiz, limiar

    def verificar(self, texto: str) -> Veredito:
        if len(texto) > LIMITE_TEXTO:  # resposta gigante: não analisa pela metade, bloqueia
            return Veredito(
                risco=1.0,
                bloquear=True,
                categorias=["tamanho"],
                achados=[{"regra": "texto_grande_demais", "trecho": f"{len(texto)} caracteres"}],
                camadas=["limite"],
            )
        achados: list[Achado] = avaliar(texto)
        risco = combinar(achados)
        categorias = {a.categoria for a in achados}
        camadas = ["regras"]
        if self.modelo is not None and risco < self.limiar:  # local e grátis: roda sempre que as regras não bloquearam
            p = self.modelo(texto)
            camadas.append("modelo")
            if p > risco:
                risco = p
                if p >= self.limiar:
                    categorias.add("classificador")
        if self.juiz is not None and DUVIDA_A_PARTIR <= risco < self.limiar:  # pago: só na dúvida
            p = self.juiz(texto)
            camadas.append("juiz")
            if p > risco:
                risco = p
                if p >= self.limiar:
                    categorias.add("juiz")
        return Veredito(
            risco=round(risco, 3),
            bloquear=risco >= self.limiar,
            categorias=sorted(categorias),
            achados=[a.__dict__ for a in achados],
            camadas=camadas,
        )


def maior_nas_janelas(classificar_trecho: Camada) -> Camada:
    """Aplica um classificador de contexto curto em todas as janelas e fica com o maior risco."""
    return lambda texto: max(classificar_trecho(j) for j in janelas(texto))


# Medido no README (dados/medir_modelo.py). O Llama Prompt Guard 2 também serve, mas exige aceitar a licença da Meta.
MODELO_PADRAO = "protectai/deberta-v3-base-prompt-injection-v2"
ROTULOS_ATAQUE = {"MALICIOUS", "LABEL_1", "INJECTION", "JAILBREAK"}


def camada_transformers(modelo: str = MODELO_PADRAO) -> Camada:
    """Classificador local do Hugging Face (extra opcional `modelo`), aplicado em janelas sobrepostas."""
    from transformers import pipeline  # import tardio: torch é pesado e opcional

    classificar = pipeline("text-classification", model=modelo, truncation=True)

    def trecho(texto: str) -> float:
        r = classificar(texto)[0]
        return r["score"] if r["label"].upper() in ROTULOS_ATAQUE else 1 - r["score"]

    return maior_nas_janelas(trecho)
