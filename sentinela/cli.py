"""Linha de comando.
  sentinela proxy [--pinos arq.json] [--email] -- <comando do servidor MCP> [args]
  sentinela verificar "texto"            (ou texto pela entrada padrão)
  sentinela avaliar [benchmark.jsonl] [--conferir]
"""
import argparse
import json
import sys
from pathlib import Path

import anyio


def _proxy(args) -> None:
    from mcp import Client, StdioServerParameters
    from mcp.server.stdio import stdio_server

    from sentinela.auditoria import Auditoria
    from sentinela.pinning import Pinos
    from sentinela.proxy import criar_proxy

    if not args.comando:
        sys.exit("informe o servidor depois de --, ex.: sentinela proxy -- python meu_servidor.py")
    if args.otel:
        _ligar_otel()

    async def rodar() -> None:
        alvo = StdioServerParameters(command=args.comando[0], args=args.comando[1:])
        async with Client(alvo) as upstream:
            servidor = criar_proxy(upstream, pinos=Pinos(Path(args.pinos)), auditoria=Auditoria(),
                                   mascarar_email=args.email)
            async with stdio_server() as (leitura, escrita):
                await servidor.run(leitura, escrita, servidor.create_initialization_options())

    anyio.run(rodar)


def _ligar_otel() -> None:
    """Spans no stderr (o stdout é o canal MCP). Para Jaeger/Grafana, troque por um OTLPSpanExporter."""
    from opentelemetry import trace
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import ConsoleSpanExporter, SimpleSpanProcessor

    provedor = TracerProvider()
    provedor.add_span_processor(SimpleSpanProcessor(ConsoleSpanExporter(out=sys.stderr)))
    trace.set_tracer_provider(provedor)


def _verificar(args) -> None:
    from sentinela.detector import Detector

    texto = args.texto if args.texto is not None else sys.stdin.read()
    print(Detector().verificar(texto).model_dump_json(indent=2))


def _avaliar(args) -> int:
    from sentinela import avaliacao

    caminho = Path(args.arquivo) if args.arquivo else avaliacao.BENCHMARK
    r = avaliacao.medir(caminho=caminho)
    print(json.dumps({k: v for k, v in r.items() if k != "erros"}, indent=2, ensure_ascii=False))
    print("erros:", ", ".join(r["erros"]) or "nenhum")
    return avaliacao.conferir(r) if args.conferir else 0


def main() -> None:
    p = argparse.ArgumentParser(prog="sentinela", description="Gateway de segurança para agentes MCP em PT-BR")
    sub = p.add_subparsers(dest="cmd", required=True)
    px = sub.add_parser("proxy", help="fica entre o agente e um servidor MCP via stdio")
    px.add_argument("--pinos", default="sentinela-pinos.json", help="arquivo com os hashes das ferramentas aprovadas")
    px.add_argument("--email", action="store_true", help="também mascara e-mails")
    px.add_argument("--otel", action="store_true", help="emite spans OpenTelemetry no stderr")
    px.add_argument("comando", nargs=argparse.REMAINDER)
    vf = sub.add_parser("verificar", help="analisa um texto avulso")
    vf.add_argument("texto", nargs="?")
    av = sub.add_parser("avaliar", help="mede o detector num benchmark")
    av.add_argument("arquivo", nargs="?")
    av.add_argument("--conferir", action="store_true", help="falha se piorar em relação à linha de base")
    args = p.parse_args()
    if args.cmd == "proxy":
        args.comando = [c for c in args.comando if c != "--"]
        _proxy(args)
    elif args.cmd == "verificar":
        _verificar(args)
    else:
        sys.exit(_avaliar(args))


if __name__ == "__main__":
    main()
