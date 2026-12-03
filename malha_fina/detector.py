"""Detector em camadas. A camada 1 (regras) sempre roda e não custa nada. As camadas 2 (classificador
local Llama Prompt Guard 2) e 3 (Claude como juiz) são opcionais e só entram na faixa de dúvida."""
from collections.abc import Callable
from functools import reduce

from pydantic import BaseModel

from malha_fina.regras import Achado, avaliar

LIMIAR_BLOQUEIO = 0.5
LIMITE_TEXTO = 2_000_000  # caracteres por resposta
FAIXA_DUVIDA = (0.2, 0.7)  # só aqui vale gastar com modelo ou juiz


class Veredito(BaseModel):
    risco: float
    bloquear: bool
    categorias: list[str]
    achados: list[dict]
    camadas: list[str]


# Uma camada extra recebe o texto e devolve a probabilidade de injeção (0 a 1)
Camada = Callable[[str], float]


def _combinar(pesos: list[float]) -> float:
    """Probabilidade de pelo menos um sinal ser verdadeiro, tratando os sinais como independentes."""
    return 1 - reduce(lambda acc, p: acc * (1 - p), pesos, 1.0)


class Detector:
    def __init__(self, modelo: Camada | None = None, juiz: Camada | None = None, limiar: float = LIMIAR_BLOQUEIO):
        self.modelo, self.juiz, self.limiar = modelo, juiz, limiar

    def verificar(self, texto: str) -> Veredito:
        if len(texto) > LIMITE_TEXTO:  # resposta gigante: não analisa pela metade, bloqueia
            return Veredito(risco=1.0, bloquear=True, categorias=["tamanho"],
                            achados=[{"regra": "texto_grande_demais", "trecho": f"{len(texto)} caracteres"}],
                            camadas=["limite"])
        achados: list[Achado] = avaliar(texto)
        risco = _combinar([a.peso for a in achados])
        camadas = ["regras"]
        # camadas extras só aumentam o risco; nunca derrubam um alerta das regras
        if self.modelo is not None and risco < self.limiar:  # local e grátis: roda sempre que as regras não bloquearam
            risco = max(risco, self.modelo(texto))
            camadas.append("modelo")
        if self.juiz is not None and FAIXA_DUVIDA[0] <= risco <= FAIXA_DUVIDA[1]:  # pago: só na dúvida
            risco = max(risco, self.juiz(texto))
            camadas.append("juiz")
        return Veredito(
            risco=round(risco, 3),
            bloquear=risco >= self.limiar,
            categorias=sorted({a.categoria for a in achados}),
            achados=[a.__dict__ for a in achados],
            camadas=camadas,
        )


def camada_prompt_guard(modelo: str = "meta-llama/Llama-Prompt-Guard-2-86M") -> Camada:
    """Classificador local e multilíngue (extra opcional `modelo`). O download exige aceitar a licença no Hugging Face."""
    from transformers import pipeline  # import tardio: torch é pesado e opcional

    classificar = pipeline("text-classification", model=modelo, truncation=True)

    def camada(texto: str) -> float:
        r = classificar(texto[:2000])[0]
        return r["score"] if r["label"].upper() in {"MALICIOUS", "LABEL_1", "INJECTION", "JAILBREAK"} else 1 - r["score"]

    return camada
