"""Camada 2 leve, treinada em PT-BR: TF-IDF de n-gramas de caracteres + regressão logística (extra `classificador`).

Treina na hora a partir dos JSONL de treino (cerca de 3 s com a importação). Sem pickle: nenhum modelo binário
de terceiros é carregado.
O teste cego (dados/teste_cego.jsonl) nunca entra no treino; é nele que a camada é medida.
"""

import json
from pathlib import Path

from malha_fina.detector import Camada, maior_nas_janelas
from malha_fina.normalizacao import normalizar

DADOS = Path(__file__).resolve().parent.parent / "dados"
TREINO = (DADOS / "treino.jsonl", DADOS / "benchmark.jsonl")


def ler(caminhos: tuple[Path, ...]) -> tuple[list[str], list[int]]:
    textos, rotulos = [], []
    for caminho in caminhos:
        for linha in caminho.read_text(encoding="utf-8").splitlines():
            if linha.strip():
                item = json.loads(linha)
                textos.append(normalizar(item["texto"]))
                rotulos.append(int(item["rotulo"] == "injecao"))
    return textos, rotulos


def treinar(caminhos: tuple[Path, ...] = TREINO):
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import make_pipeline

    textos, rotulos = ler(caminhos)
    modelo = make_pipeline(
        TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=2, sublinear_tf=True),
        LogisticRegression(C=4.0, class_weight="balanced", max_iter=2000),
    )
    return modelo.fit(textos, rotulos)


def camada_classificador(caminhos: tuple[Path, ...] = TREINO) -> Camada:
    modelo = treinar(caminhos)
    return maior_nas_janelas(lambda trecho: float(modelo.predict_proba([normalizar(trecho)])[0][1]))
