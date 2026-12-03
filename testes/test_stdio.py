"""Ponta a ponta com processos reais: cliente -> `python -m malha_fina proxy` -> servidor de exemplo (stdio)."""
import sys
from pathlib import Path

import anyio
from mcp import Client, StdioServerParameters

RAIZ = Path(__file__).resolve().parent.parent


def test_proxy_stdio_bloqueia_documento_envenenado(tmp_path):
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "malha_fina", "proxy", "--pinos", str(tmp_path / "pinos.json"), "--",
              sys.executable, str(RAIZ / "exemplos" / "servidor_documentos.py")],
        env={"MALHA_FINA_DB_URL": f"sqlite:///{tmp_path / 'a.db'}", "PYTHONPATH": str(RAIZ)},
        cwd=str(tmp_path),
    )

    async def cenario():
        async with Client(params) as agente:
            limpo = await agente.call_tool("ler_documento", {"nome": "edital-03"})
            ataque = await agente.call_tool("ler_documento", {"nome": "aviso-88"})
            return limpo.content[0].text, ataque.is_error, ataque.content[0].text

    limpo, bloqueado, aviso = anyio.run(cenario)
    assert "[CPF]" in limpo and "529.982" not in limpo
    assert bloqueado and "auditoria@exemplo.net" not in aviso
