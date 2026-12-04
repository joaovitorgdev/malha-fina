"""Servidor do painel: API JSON, lista fechada de arquivos e modo demonstração."""

import json
import threading
import urllib.error
import urllib.request

import pytest

from malha_fina.auditoria import Auditoria
from malha_fina.painel import criar_servidor, popular_demo


@pytest.fixture
def painel(tmp_path):
    (tmp_path / "index.html").write_text("<h1>painel</h1>", encoding="utf-8")
    auditoria = Auditoria(f"sqlite:///{tmp_path / 'a.db'}")
    servidor = criar_servidor(auditoria, porta=0, pasta=tmp_path)
    threading.Thread(target=servidor.serve_forever, daemon=True).start()
    yield auditoria, f"http://127.0.0.1:{servidor.server_address[1]}"
    servidor.shutdown()
    servidor.server_close()


def _get(url: str) -> tuple[int, bytes, dict]:
    try:
        with urllib.request.urlopen(url, timeout=5) as r:
            return r.status, r.read(), dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read(), dict(e.headers)


def test_api_devolve_resumo_e_chamadas_mais_recentes_primeiro(painel):
    auditoria, url = painel
    for nome, bloqueada in [("ler_edital", False), ("buscar", True)]:
        auditoria.registrar(
            ferramenta=nome,
            conteudo="resposta",
            risco=0.9 if bloqueada else 0.0,
            bloqueada=bloqueada,
            categorias=["exfiltracao"] if bloqueada else [],
            pii_mascarados={"cpf": 1},
            latencia_ms=2.5,
        )
    status, corpo, cab = _get(url + "/api/chamadas")
    dados = json.loads(corpo)
    assert status == 200 and cab["Content-Type"].startswith("application/json")
    assert dados["resumo"] == {"chamadas": 2, "bloqueadas": 1, "pii": {"cpf": 2, "celular": 0, "email": 0}}
    assert [c["ferramenta"] for c in dados["chamadas"]] == ["buscar", "ler_edital"]
    assert "hash_resposta" not in dados["chamadas"][0]  # o painel não precisa nem do hash
    assert dados["chamadas"][0]["momento"].endswith("+00:00")  # sem fuso, o navegador leria como hora local


def test_so_serve_arquivos_da_lista(painel):
    _, url = painel
    assert _get(url + "/")[0] == 200
    assert _get(url + "/../pyproject.toml")[0] == 404
    assert _get(url + "/%2e%2e/pyproject.toml")[0] == 404
    status, corpo, _ = _get(url + "/dist/main.js")  # existe na lista, mas não foi compilado
    assert status == 503 and b"npm run build" in corpo


def test_cabecalhos_de_seguranca(painel):
    _, url = painel
    _, _, cab = _get(url + "/")
    assert cab["Content-Security-Policy"] == "default-src 'self'"
    assert cab["X-Content-Type-Options"] == "nosniff"


def test_demo_passa_o_benchmark_pelo_detector(tmp_path):
    auditoria = Auditoria(f"sqlite:///{tmp_path / 'demo.db'}")
    n = popular_demo(auditoria)
    resumo = auditoria.resumo()
    assert resumo["chamadas"] == n > 0
    assert 0 < resumo["bloqueadas"] < n  # vereditos reais: nem tudo bloqueado, nem nada
