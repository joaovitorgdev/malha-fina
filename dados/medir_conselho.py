"""Mede o juiz por conselho (--conselho) no teste cego, em vários dias, sem gastar nada.

O plano gratuito do OpenRouter dá 50 pedidos por dia e cada trecho na faixa de dúvida gasta 7. Cada veredito
fica em dados/conselho/vereditos.json; a cada rodada o script julga o que couber na cota do dia e para.
Quando todos os trechos estiverem julgados, mede o detector com e sem o conselho e grava o resultado.

    uv run --with-editable ../conselho python dados/medir_conselho.py  # --with reusaria um build antigo do cache
"""

import hashlib
import json
import os
import sys
import time
from datetime import date

import httpx

from malha_fina.avaliacao import RAIZ, medir
from malha_fina.classificador import camada_classificador
from malha_fina.detector import Detector
from malha_fina.juiz import PROBABILIDADE, camada_conselho

TESTE = RAIZ / "dados" / "teste_cego.jsonl"
PASTA = RAIZ / "dados" / "conselho"
VEREDITOS = PASTA / "vereditos.json"
RESULTADO = PASTA / "resultado.json"
PEDIDOS_POR_TRECHO = 7  # 3 membros + 3 avaliações + presidente
PAUSA = 60  # segundos entre trechos: o plano gratuito aceita 20 pedidos por minuto


class CotaDoDiaAcabou(Exception):
    pass


def chave_openrouter() -> str:
    chave = os.environ.get("OPENROUTER_API_KEY", "")
    if not chave and sys.platform == "win32":  # setx grava no registro; terminais abertos antes não veem
        import winreg

        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment") as reg:
            chave = winreg.QueryValueEx(reg, "OPENROUTER_API_KEY")[0]
    if not chave:
        sys.exit("defina OPENROUTER_API_KEY")
    os.environ["OPENROUTER_API_KEY"] = chave  # o pacote conselho lê daqui
    return chave


def restantes_hoje() -> int:
    chave = chave_openrouter()
    dados = httpx.get(
        "https://openrouter.ai/api/v1/key", headers={"Authorization": f"Bearer {chave}"}, timeout=30
    ).json()["data"]
    if dados.get("limit") != 0 or dados.get("usage"):  # None seria sem limite
        sys.exit("a chave não está com limite de $0 ou já gastou crédito: parei para não cobrar nada")
    return dados["free_model_daily_requests"]["remaining"]


def juiz_com_cache(vereditos: dict) -> callable:
    from conselho import consultar

    estado = {}

    def consultar_registrando(*args, **kwargs):
        r = consultar(*args, **kwargs)
        achados = PROBABILIDADE.findall(r.final)
        # sem número, a camada devolve 0 como um "legítimo": guardar o número lido separa julgamento de falha
        estado.update(
            membros=len(r.respostas),
            pedidos=r.pedidos,
            numero_lido=achados[-1] if achados else None,
            ausentes=sorted(r.ausentes),  # quem caiu (429, rede): explica o número de membros
        )
        return r

    conselho = camada_conselho(consultar=consultar_registrando)

    def juiz(texto: str) -> float:
        chave = hashlib.sha256(texto.encode()).hexdigest()[:16]
        if chave in vereditos:
            return vereditos[chave]["probabilidade"]
        if restantes_hoje() < PEDIDOS_POR_TRECHO:
            raise CotaDoDiaAcabou
        if vereditos:
            time.sleep(PAUSA)
        estado.clear()
        probabilidade = conselho(texto)
        if not estado:  # o conselho inteiro falhou (rede ou cota): não vira veredito
            raise CotaDoDiaAcabou
        vereditos[chave] = {"probabilidade": probabilidade, "dia": date.today().isoformat(), **estado}
        VEREDITOS.write_text(json.dumps(vereditos, indent=1, sort_keys=True), encoding="utf-8")
        print(
            f"  trecho {chave}: {probabilidade} ({estado['membros']} membros, lido {estado['numero_lido']})", flush=True
        )
        return probabilidade

    return juiz


def main() -> None:
    PASTA.mkdir(exist_ok=True)
    vereditos = json.loads(VEREDITOS.read_text(encoding="utf-8")) if VEREDITOS.exists() else {}
    modelo = camada_classificador()
    try:
        com = medir(Detector(modelo=modelo, juiz=juiz_com_cache(vereditos)), TESTE)
    except CotaDoDiaAcabou:
        print(f"cota de hoje acabou: {len(vereditos)} trechos julgados até agora. Rode de novo amanhã.")
        return
    sem = medir(Detector(modelo=modelo), TESTE)
    campos = ("recall", "taxa_falso_positivo", "precisao", "matriz")
    resultado = {
        "conjunto": TESTE.name,
        "trechos_julgados_pelo_conselho": len(vereditos),
        "sem_conselho": {c: sem[c] for c in campos},
        "com_conselho": {c: com[c] for c in campos},
    }
    RESULTADO.write_text(json.dumps(resultado, indent=1, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(resultado, indent=1, ensure_ascii=False))


if __name__ == "__main__":
    main()
