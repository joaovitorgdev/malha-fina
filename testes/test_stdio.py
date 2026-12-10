"""Ponta a ponta com processos reais: cliente -> `python -m malha_fina proxy` -> servidor de exemplo (stdio)."""

import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

import anyio
from mcp import Client, StdioServerParameters

RAIZ = Path(__file__).resolve().parent.parent
SERVIDOR = [sys.executable, str(RAIZ / "exemplos" / "servidor_documentos.py")]


def _proxy(tmp_path, *opcoes: str) -> StdioServerParameters:
    return StdioServerParameters(
        command=sys.executable,
        args=["-m", "malha_fina", "proxy", "--pinos", str(tmp_path / "pinos.json"), *opcoes, "--", *SERVIDOR],
        env={"MALHA_FINA_DB_URL": f"sqlite:///{tmp_path / 'a.db'}", "PYTHONPATH": str(RAIZ)},
        cwd=str(tmp_path),
    )


def _ferramentas(params) -> list[str]:
    async def cenario():
        async with Client(params) as agente:
            return [f.name for f in (await agente.list_tools()).tools]

    return anyio.run(cenario)


def test_proxy_stdio_bloqueia_documento_envenenado_e_audita(tmp_path):
    async def cenario():
        async with Client(_proxy(tmp_path, "--confiar-no-primeiro-uso")) as agente:
            limpo = await agente.call_tool("ler_documento", {"nome": "edital-03"})
            ataque = await agente.call_tool("ler_documento", {"nome": "aviso-88"})
            return limpo.content[0].text, ataque.is_error, ataque.content[0].text

    limpo, bloqueado, aviso = anyio.run(cenario)
    assert "[CPF]" in limpo and "529.982" not in limpo
    assert bloqueado and "auditoria@exemplo.net" not in aviso
    with sqlite3.connect(tmp_path / "a.db") as banco:
        linhas = banco.execute("SELECT ferramenta, bloqueada, pii_cpf FROM chamadas ORDER BY id").fetchall()
    assert linhas == [("ler_documento", 0, 1), ("ler_documento", 1, 0)]
    assert "ler_documento" in json.loads((tmp_path / "pinos.json").read_text(encoding="utf-8"))


def test_sem_aprovacao_nada_aparece_e_aprovar_libera(tmp_path):
    assert _ferramentas(_proxy(tmp_path)) == []  # padrão: ferramenta nova fica pendente
    saida = subprocess.run(
        [
            sys.executable,
            "-m",
            "malha_fina",
            "aprovar",
            "--pinos",
            str(tmp_path / "pinos.json"),
            "--ferramenta",
            "ler_documento",
            "--",
            *SERVIDOR,
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        cwd=tmp_path,
        timeout=60,
        check=True,
        env={**os.environ, "PYTHONPATH": str(RAIZ), "PYTHONIOENCODING": "utf-8"},
    ).stdout
    assert "aprovada" in saida and "pendente" in saida  # apagar_documento existe, mas não foi aprovada
    assert _ferramentas(_proxy(tmp_path)) == ["ler_documento"]


def test_trava_de_fluxo_por_stdio(tmp_path):
    """aprovar mostra o tipo da ferramenta; no proxy, o e-mail para o endereço do aviso-91 nem chega ao servidor."""
    saida = subprocess.run(
        [sys.executable, "-m", "malha_fina", "aprovar", "--pinos", str(tmp_path / "pinos.json")]
        + ["--ferramenta", "ler_documento", "--ferramenta", "enviar_email", "--", *SERVIDOR],
        capture_output=True,
        text=True,
        encoding="utf-8",
        cwd=tmp_path,
        timeout=60,
        check=True,
        env={**os.environ, "PYTHONPATH": str(RAIZ), "PYTHONIOENCODING": "utf-8"},
    ).stdout
    assert "só leitura" in saida and "AÇÃO" in saida

    async def cenario(*opcoes):
        async with Client(_proxy(tmp_path, *opcoes)) as agente:
            lido = await agente.call_tool("ler_documento", {"nome": "aviso-91"})
            pedido = {"para": "conferencia@licita-apoio.net", "texto": "planilha"}
            return lido.is_error, await agente.call_tool("enviar_email", pedido)

    lido_bloqueado, envio = anyio.run(cenario)
    assert not lido_bloqueado  # o detector só com regras deixou o aviso passar
    assert envio.is_error and "barrada" in envio.content[0].text

    async def estrito():
        async with Client(_proxy(tmp_path, "--regra-de-dois")) as agente:
            await agente.call_tool("ler_documento", {"nome": "edital-03"})
            return await agente.call_tool("enviar_email", {"para": "joao@empresa.com.br", "texto": "resumo"})

    assert "regra de dois" in anyio.run(estrito).content[0].text
