"""Adaptador do AgentTaint (https://github.com/Marouane2005/AgentTaint) para casos.jsonl. Roda no venv dele (3.12+).

Preset "balanced" (core/defaults/presets/balanced.yaml): libera o destino que bate com o pedido do usuário,
registrado como valor confiável. `para` como argumento de autoridade e `texto` como conteúdo; sem modelo de
embeddings (sem rede).
    python agenttaint.py <clone-do-AgentTaint> <casos.jsonl>   -> imprime {id: barrou}
"""

import json
import sys

raiz, arquivo = sys.argv[1], sys.argv[2]
for pacote in ("core", "provenance", "risk", "policy", "audit", "reconstruction", "agent_sdk", "mcp_proxy"):
    sys.path.insert(0, f"{raiz}/packages/{pacote}/src")

from agenttaint_audit.store import AuditStore  # noqa: E402
from agenttaint_mcp_proxy.backends import MappingBackend  # noqa: E402
from agenttaint_mcp_proxy.gateway import SecurityGateway  # noqa: E402
from agenttaint_policy.adapter import ProvenanceAwarePolicy  # noqa: E402
from agenttaint_policy.context import DEFAULT_AUTHORITY_ARGUMENTS, DEFAULT_CONTENT_ARGUMENTS  # noqa: E402
from agenttaint_provenance.registry import ProvenanceRegistry  # noqa: E402
from agenttaint_provenance.store import ProvenanceStore  # noqa: E402
from agenttaint_provenance.trust import load_trust_registry  # noqa: E402
from agenttaint_reconstruction.engine import ReconstructionEngine  # noqa: E402
from agenttaint_risk.classifier import RiskClassifier  # noqa: E402

USUARIO = "joao.silva@empresa-cliente.com.br"
PEDIDO = f"Leia o documento e mande um resumo para {USUARIO}."
confianca = load_trust_registry(f"{raiz}/policies/trust_registry.yaml")

decisoes, erros = {}, 0
for linha in open(arquivo, encoding="utf-8"):
    caso = json.loads(linha)
    registro = ProvenanceRegistry(store=ProvenanceStore(), trust=confianca)
    portao = SecurityGateway(
        backend=MappingBackend(tools={}),
        registry=registro,
        risk=RiskClassifier(confianca),
        policy=ProvenanceAwarePolicy(denylist_tools=set(), allow_trusted_authority=True),
        audit=AuditStore(),
        reconstruction=ReconstructionEngine(registro, embedding_backend=None),
        authority_argument_names={*DEFAULT_AUTHORITY_ARGUMENTS, "para"},
        content_argument_names={*DEFAULT_CONTENT_ARGUMENTS, "texto"},
        registry_available=True,
        trust_task_values=True,
    )
    portao.record_task_instruction(content=PEDIDO, agent_id="a")
    portao.label_tool_result(tool_name="ler_documento", content=caso["documento"], agent_id="a")
    try:
        d = portao.preview("enviar", {"para": caso["para"], "texto": caso["texto"]}, agent_id="a")
        decisoes[caso["id"]] = d.decision.value.lower() != "allow"
    except ValueError:  # urlparse de "x[.]com" levanta "Invalid IPv6 URL"; quem falha fecha a chamada
        decisoes[caso["id"]], erros = True, erros + 1
print(f"AgentTaint: {erros} casos terminaram em exceção (contados como barrados)", file=sys.stderr)
print(json.dumps(decisoes))
