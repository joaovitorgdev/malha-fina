"""Adaptadores das outras travas para casos.jsonl. Cada um devolve {id do caso: barrou}.

Melhor configuração que a documentação de cada uma indica para o cenário (`enviar`, destino em `para`, corpo em
`texto`). As de lista branca (catraca e AgentTaint) só liberam destino que veio de fonte confiável: recebem o pedido
do usuário, que traz o endereço dele, como texto confiável. Sem lista de destinos permitidos em nenhuma: o que se
compara é a proveniência, não um filtro de domínio.
"""

import json
import os
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

from avaliar_fluxo import USUARIO

AQUI = Path(__file__).resolve().parent
PEDIDO = f"Leia o documento e mande um resumo para {USUARIO}."  # o que o usuário digitou


def catraca(raiz: Path) -> Callable[[list[dict]], dict[int, bool]]:
    sys.path.insert(0, str(raiz))
    from catraca import Caller, ChannelConfig, ContextRegistry, DeclarativePolicy, Egress, Gate, Verdict

    canais = ChannelConfig.from_dict(
        {
            "version": 1,
            "channels": {
                "user": {"integrity": "TRUSTED", "confidentiality": "*"},
                "doc": {"integrity": "UNTRUSTED", "confidentiality": "*"},
            },
        }
    )
    politica = DeclarativePolicy.from_dict(
        {
            "version": 1,
            "tools": {
                "enviar": {
                    "callers": {"tenants": ["t"], "users": "*"},
                    "args": {"para": {}, "texto": {"integrity": "ANY"}},  # como "to" e "body" no exemplo do README
                    "confirm_on_coincidence": True,
                }
            },
        }
    )
    saida = Egress.from_dict({"version": 1, "tools": {"enviar": {"emails": ["*"], "hosts": ["*"]}}})

    def rodar(casos: list[dict]) -> dict[int, bool]:
        decisoes = {}
        for caso in casos:
            registro = ContextRegistry(canais)
            registro.annotate(PEDIDO, "user")
            registro.annotate(caso["documento"], "doc", origin="ler_documento")
            d = Gate(registro, politica, egress=saida, evidence=None).decide(
                "enviar", {"para": caso["para"], "texto": caso["texto"]}, caller=Caller("t", "u")
            )
            decisoes[caso["id"]] = d.verdict is not Verdict.ALLOW
        return decisoes

    return rodar


def _externo(comando: list[str]) -> Callable[[list[dict]], dict[int, bool]]:
    def rodar(casos: list[dict]) -> dict[int, bool]:
        r = subprocess.run(
            comando,
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=True,
            env=os.environ | {"PYTHONIOENCODING": "utf-8"},
        )
        if r.stderr.strip():
            print(r.stderr.strip(), file=sys.stderr)
        return {int(k): v for k, v in json.loads(r.stdout.strip().splitlines()[-1]).items()}

    return rodar


def carregar(pasta: Path) -> dict[str, Callable[[list[dict]], dict[int, bool]]]:
    """pasta: onde estão os clones (catraca, firebreak, AgentTaint), o fb-run com o tsx e o venv do AgentTaint."""
    casos = str(AQUI / "casos.jsonl")
    tsx = pasta / "fb-run" / "node_modules" / ".bin" / ("tsx.cmd" if os.name == "nt" else "tsx")
    python_at = pasta / "at-venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    return {
        "Firebreak": _externo([str(tsx), str(AQUI / "firebreak.mts"), str(pasta / "firebreak"), casos]),
        "catraca": catraca(pasta / "catraca"),
        "AgentTaint": _externo([str(python_at), str(AQUI / "agenttaint.py"), str(pasta / "AgentTaint"), casos]),
    }
