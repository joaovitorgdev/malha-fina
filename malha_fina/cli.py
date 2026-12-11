"""Linha de comando.
  malha-fina aprovar [--pinos arq.json] [--ferramenta NOME ... | --todas] -- <comando do servidor MCP> [args]
  malha-fina proxy   [--pinos arq.json] [--confiar-no-primeiro-uso] [--email] [--otel] [--regra-de-dois]
                     [--sessao-compartilhada arq.db [--validade-sessao HORAS]] -- <servidor> [args]
  malha-fina verificar "texto"                   (ou texto pela entrada padrão)
  malha-fina avaliar [benchmark.jsonl] [--conferir]
  malha-fina painel  [--porta 8765] [--demo]
Opções de detector (proxy, verificar, avaliar): --classificador | --modelo [NOME] ; --juiz [--juiz-modelo M]
"""

import argparse
import json
import sys
from pathlib import Path

import anyio


def _detector(args):
    from malha_fina.detector import MODELO_PADRAO, Detector, camada_transformers

    modelo = None
    if args.classificador:
        from malha_fina.classificador import camada_classificador

        modelo = camada_classificador()
    elif args.modelo:
        modelo = camada_transformers(args.modelo or MODELO_PADRAO)
    juiz = None
    if args.juiz:
        from malha_fina.juiz import camada_juiz

        juiz = camada_juiz(args.juiz_modelo)
    elif args.conselho:
        from malha_fina.juiz import camada_conselho

        juiz = camada_conselho()
    return Detector(modelo=modelo, juiz=juiz)


def _servidor(args):
    from mcp import StdioServerParameters

    if not args.comando:
        sys.exit(f"informe o servidor depois de --, ex.: malha-fina {args.cmd} -- python meu_servidor.py")
    return StdioServerParameters(command=args.comando[0], args=args.comando[1:])


def _proxy(args) -> None:
    from mcp import Client
    from mcp.server.stdio import stdio_server

    from malha_fina.auditoria import Auditoria
    from malha_fina.fluxo import Sessao
    from malha_fina.pinning import Pinos
    from malha_fina.proxy import criar_proxy

    alvo, detector = _servidor(args), _detector(args)
    sessao = Sessao(estrito=args.regra_de_dois, confiavel=args.conteudo_confiavel)
    if args.sessao_compartilhada:
        from malha_fina.sessao_compartilhada import SessaoCompartilhada

        sessao = SessaoCompartilhada(
            args.sessao_compartilhada,
            estrito=args.regra_de_dois,
            validade=args.validade_sessao * 3600,
            confiavel=args.conteudo_confiavel,
        )
    if args.otel:
        _ligar_otel()

    async def rodar() -> None:
        async with Client(alvo) as upstream:
            pinos = Pinos(Path(args.pinos), confiar_no_primeiro_uso=args.confiar_no_primeiro_uso)
            servidor = criar_proxy(
                upstream,
                detector=detector,
                pinos=pinos,
                auditoria=Auditoria(),
                mascarar_email=args.email,
                sessao=sessao,
            )
            async with stdio_server() as (leitura, escrita):
                await servidor.run(leitura, escrita, servidor.create_initialization_options())

    anyio.run(rodar)


def _aprovar(args) -> None:
    """Mostra cada ferramenta do servidor com o veredito das regras (o mesmo que o proxy aplica às definições) e grava a
    aprovação das que o operador aceitar."""
    from mcp import Client

    from malha_fina.fluxo import e_acao
    from malha_fina.pinning import Pinos, impressao
    from malha_fina.proxy import verificar_definicao

    alvo = _servidor(args)
    escolhidas = set(args.ferramenta or [])
    interativo = not args.todas and not escolhidas
    if interativo and not sys.stdin.isatty():
        sys.exit("sem terminal interativo: use --ferramenta NOME (uma ou mais vezes) ou --todas")

    async def rodar() -> None:
        pinos = Pinos(Path(args.pinos))
        async with Client(alvo) as upstream:
            ferramentas, cursor = [], None
            while True:
                pagina = await upstream.list_tools(cursor=cursor)
                ferramentas += pagina.tools
                if not (cursor := pagina.next_cursor):
                    break
        for f in ferramentas:
            definicao = f.model_dump(by_alias=True, exclude_none=True)
            veredito = verificar_definicao(definicao)
            if veredito.bloquear:
                print(f"✗ {f.name}: descrição com sinais de injeção ({', '.join(veredito.categorias)}); não aprovada")
                continue
            anterior = pinos.hashes.get(f.name)
            if anterior == impressao(definicao):
                print(f"✓ {f.name}: já aprovada, sem mudança")
                continue
            estado = "MUDOU desde a aprovação" if anterior else "nova"
            # a anotação entra no hash: aprovar aqui é o que torna confiável o "só leitura" declarado pelo servidor
            tipo = "AÇÃO: pode alterar estado ou enviar dados" if e_acao(definicao) else "só leitura"
            print(f"? {f.name} ({estado}; {tipo}): {(f.description or '').strip()[:200]}")
            if interativo:
                aceita = input("  aprovar? [s/N] ").strip().lower() == "s"
            else:
                aceita = args.todas or f.name in escolhidas
            if aceita:
                pinos.aprovar(f.name, definicao)
                print("  aprovada")
            else:
                print("  pendente: o proxy não lista nem deixa chamar")
        print(f"pinos em {args.pinos}")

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
    texto = args.texto if args.texto is not None else sys.stdin.read()
    print(_detector(args).verificar(texto).model_dump_json(indent=2))


def _avaliar(args) -> int:
    from malha_fina import avaliacao

    caminho = Path(args.arquivo) if args.arquivo else avaliacao.BENCHMARK
    if args.classificador:
        from malha_fina.classificador import TREINO

        if caminho.resolve() in {p.resolve() for p in TREINO}:
            print(f"aviso: o classificador treina com {caminho.name}; meça no teste cego", file=sys.stderr)
    r = avaliacao.medir(_detector(args), caminho=caminho)
    print(json.dumps({k: v for k, v in r.items() if k != "erros"}, indent=2, ensure_ascii=False))
    print("erros:", ", ".join(r["erros"]) or "nenhum")
    perfil = "regras+classificador" if args.classificador else f"regras+{args.modelo}" if args.modelo else "regras"
    return avaliacao.conferir(r, caminho, perfil) if args.conferir else 0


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


def _opcoes_detector(p: argparse.ArgumentParser) -> None:
    from malha_fina.detector import MODELO_PADRAO
    from malha_fina.juiz import MODELO_JUIZ

    g = p.add_mutually_exclusive_group()
    g.add_argument("--classificador", action="store_true", help="camada 2 leve treinada em PT-BR (extra classificador)")
    g.add_argument(
        "--modelo", nargs="?", const=MODELO_PADRAO, help=f"camada 2 do Hugging Face (padrão {MODELO_PADRAO})"
    )
    j = p.add_mutually_exclusive_group()
    j.add_argument("--juiz", action="store_true", help="camada 3: Claude julga os casos de dúvida (extra juiz)")
    j.add_argument(
        "--conselho",
        action="store_true",
        help="camada 3: conselho de modelos gratuitos julga os casos de dúvida (pacote conselho; membros em "
        "CONSELHO_MEMBROS). Lento: para lotes e avaliação",
    )
    p.add_argument("--juiz-modelo", default=MODELO_JUIZ, help=f"modelo do juiz (padrão {MODELO_JUIZ})")


def separar_servidor(comando: list[str]) -> list[str]:
    """Tira só o separador '--' inicial: um '--' dentro dos argumentos do servidor é dele."""
    return comando[1:] if comando[:1] == ["--"] else comando


def _horas(valor: str) -> float:
    horas = float(valor)
    if not 0 < horas <= 24 * 365:  # 0, negativa ou nan desligariam a trava; inf deixaria o arquivo crescer
        raise argparse.ArgumentTypeError(f"precisa estar entre 0 e 8760 horas, não {valor}")
    return horas


def criar_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="malha-fina", description="Gateway de segurança para agentes MCP em PT-BR")
    sub = p.add_subparsers(dest="cmd", required=True)
    ap = sub.add_parser("aprovar", help="revisa e aprova as ferramentas de um servidor MCP")
    ap.add_argument("--pinos", default="malha-fina-pinos.json", help="arquivo com as ferramentas aprovadas")
    ap.add_argument("--todas", action="store_true", help="aprova todas as ferramentas cuja descrição passa nas regras")
    ap.add_argument("--ferramenta", action="append", metavar="NOME", help="aprova só esta ferramenta (pode repetir)")
    ap.add_argument("comando", nargs=argparse.REMAINDER)
    px = sub.add_parser("proxy", help="fica entre o agente e um servidor MCP via stdio")
    px.add_argument("--pinos", default="malha-fina-pinos.json", help="arquivo com as ferramentas aprovadas")
    px.add_argument(
        "--confiar-no-primeiro-uso",
        action="store_true",
        help="aprova sozinha a primeira versão de cada ferramenta (só para desenvolvimento e demo)",
    )
    px.add_argument("--email", action="store_true", help="também mascara e-mails")
    px.add_argument("--otel", action="store_true", help="emite spans OpenTelemetry no stderr")
    px.add_argument(
        "--regra-de-dois",
        action="store_true",
        help="depois de ler qualquer conteúdo, barra toda ação (não só as com destino vindo do documento)",
    )
    px.add_argument(
        "--sessao-compartilhada",
        metavar="ARQUIVO",
        help="arquivo SQLite da sessão da trava; use o mesmo em todos os proxies do agente para que a ação num "
        "servidor veja o que foi lido em outro",
    )
    px.add_argument(
        "--validade-sessao",
        type=_horas,
        default=12.0,
        metavar="HORAS",
        help="por quantas horas uma leitura conta na sessão compartilhada (padrão: 12)",
    )
    px.add_argument(
        "--conteudo-confiavel",
        action="store_true",
        help="servidor cujo conteúdo só o usuário escreve (as notas dele): o que ele devolve não entra na sessão "
        "da trava, mas as ações dele continuam conferidas. Nunca em caixa de entrada, agenda com convites ou web",
    )
    _opcoes_detector(px)
    px.add_argument("comando", nargs=argparse.REMAINDER)
    vf = sub.add_parser("verificar", help="analisa um texto avulso")
    vf.add_argument("texto", nargs="?")
    _opcoes_detector(vf)
    av = sub.add_parser("avaliar", help="mede o detector num benchmark")
    av.add_argument("arquivo", nargs="?")
    av.add_argument("--conferir", action="store_true", help="falha se piorar em relação à linha de base")
    _opcoes_detector(av)
    pn = sub.add_parser("painel", help="abre o painel da auditoria no navegador (127.0.0.1)")
    pn.add_argument("--porta", type=int, default=8765)
    pn.add_argument("--demo", action="store_true", help="banco temporário com o benchmark passado pelo detector")
    return p


def main(argv: list[str] | None = None) -> None:
    args = criar_parser().parse_args(argv)
    if args.cmd in ("proxy", "aprovar"):
        args.comando = separar_servidor(args.comando)
    acoes = {"proxy": _proxy, "aprovar": _aprovar, "verificar": _verificar, "painel": _painel}
    if args.cmd == "avaliar":
        sys.exit(_avaliar(args))
    acoes[args.cmd](args)


if __name__ == "__main__":
    main()
