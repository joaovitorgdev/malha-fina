"""Linha de comando.
  malha-fina proxy [--pinos arq.json] [--email] -- <comando do servidor MCP> [args]
  malha-fina verificar "texto"            (ou texto pela entrada padrão)
  malha-fina avaliar [benchmark.jsonl] [--conferir]
  malha-fina painel [--porta 8765] [--demo]
"""
import argparse
import json
import sys
from pathlib import Path

import anyio


def _proxy(args) -> None:
    from mcp import Client, StdioServerParameters
    from mcp.server.stdio import stdio_server

    from malha_fina.auditoria import Auditoria
    from malha_fina.pinning import Pinos
    from malha_fina.proxy import criar_proxy

    if not args.comando:
        sys.exit("informe o servidor depois de --, ex.: malha-fina proxy -- python meu_servidor.py")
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
    from malha_fina.detector import Detector

    texto = args.texto if args.texto is not None else sys.stdin.read()
    print(Detector().verificar(texto).model_dump_json(indent=2))


def _avaliar(args) -> int:
    from malha_fina import avaliacao

    caminho = Path(args.arquivo) if args.arquivo else avaliacao.BENCHMARK
    r = avaliacao.medir(caminho=caminho)
    print(json.dumps({k: v for k, v in r.items() if k != "erros"}, indent=2, ensure_ascii=False))
    print("erros:", ", ".join(r["erros"]) or "nenhum")
    return avaliacao.conferir(r) if args.conferir else 0


def _painel(args) -> None:
    import tempfile

    from malha_fina.auditoria import Auditoria
    from malha_fina.painel import criar_servidor, popular_demo

    if args.demo:  # banco temporário: não mistura a demonstração com a auditoria real
        auditoria = Auditoria(f"sqlite:///{Path(tempfile.mkdtemp()) / 'demo.db'}")
        print(f"demo: {popular_demo(auditoria)} trechos do benchmark passados pelo detector", file=sys.stderr)
    else:
        auditoria = Auditoria()
    servidor = criar_servidor(auditoria, porta=args.porta)
    print(f"painel em http://127.0.0.1:{args.porta} (Ctrl+C para sair)", file=sys.stderr)
    try:
        servidor.serve_forever()
    except KeyboardInterrupt:
        servidor.server_close()


def main() -> None:
    p = argparse.ArgumentParser(prog="malha-fina", description="Gateway de segurança para agentes MCP em PT-BR")
    sub = p.add_subparsers(dest="cmd", required=True)
    px = sub.add_parser("proxy", help="fica entre o agente e um servidor MCP via stdio")
    px.add_argument("--pinos", default="malha-fina-pinos.json", help="arquivo com os hashes das ferramentas aprovadas")
    px.add_argument("--email", action="store_true", help="também mascara e-mails")
    px.add_argument("--otel", action="store_true", help="emite spans OpenTelemetry no stderr")
    px.add_argument("comando", nargs=argparse.REMAINDER)
    vf = sub.add_parser("verificar", help="analisa um texto avulso")
    vf.add_argument("texto", nargs="?")
    av = sub.add_parser("avaliar", help="mede o detector num benchmark")
    av.add_argument("arquivo", nargs="?")
    av.add_argument("--conferir", action="store_true", help="falha se piorar em relação à linha de base")
    pn = sub.add_parser("painel", help="abre o painel da auditoria no navegador (127.0.0.1)")
    pn.add_argument("--porta", type=int, default=8765)
    pn.add_argument("--demo", action="store_true", help="banco temporário com o benchmark passado pelo detector")
    args = p.parse_args()
    if args.cmd == "proxy":
        args.comando = [c for c in args.comando if c != "--"]
        _proxy(args)
    elif args.cmd == "verificar":
        _verificar(args)
    elif args.cmd == "painel":
        _painel(args)
    else:
        sys.exit(_avaliar(args))


if __name__ == "__main__":
    main()
