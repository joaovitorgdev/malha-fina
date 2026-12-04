"""Painel da auditoria: servidor HTTP local (só 127.0.0.1) que entrega a API JSON e o front-end em TypeScript.

O front fica em painel/ e é compilado com `npm run build` (gera painel/dist/). Sem framework web: http.server basta
para um painel de uso local.
"""

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from malha_fina.auditoria import Auditoria

PASTA = Path(__file__).resolve().parent.parent / "painel"
# Lista fechada de arquivos servidos: nada de montar caminho a partir da URL (evita path traversal).
ARQUIVOS = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/estilo.css": ("estilo.css", "text/css; charset=utf-8"),
    "/dist/main.js": ("dist/main.js", "text/javascript; charset=utf-8"),
    "/dist/dados.js": ("dist/dados.js", "text/javascript; charset=utf-8"),
}


def dados_api(auditoria: Auditoria, limite: int = 500) -> dict:
    return {"resumo": auditoria.resumo(), "chamadas": auditoria.listar(limite)}


def criar_servidor(auditoria: Auditoria, porta: int = 8765, pasta: Path = PASTA) -> ThreadingHTTPServer:
    class Tratador(BaseHTTPRequestHandler):
        def _responder(self, status: int, corpo: bytes, tipo: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", tipo)
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'self'")
            self.end_headers()
            self.wfile.write(corpo)

        def do_GET(self) -> None:  # noqa: N802 (nome exigido pelo http.server)
            rota = self.path.split("?", 1)[0]
            if rota == "/api/chamadas":
                corpo = json.dumps(dados_api(auditoria), ensure_ascii=False).encode()
                return self._responder(200, corpo, "application/json; charset=utf-8")
            if rota not in ARQUIVOS:
                return self._responder(404, b"nao encontrado", "text/plain; charset=utf-8")
            nome, tipo = ARQUIVOS[rota]
            arquivo = pasta / nome
            if not arquivo.exists():
                msg = "painel nao compilado: rode 'npm ci && npm run build' dentro de painel/"
                return self._responder(503, msg.encode(), "text/plain; charset=utf-8")
            self._responder(200, arquivo.read_bytes(), tipo)

        def log_message(self, *args) -> None:  # silencioso: o terminal é do usuário
            pass

    return ThreadingHTTPServer(("127.0.0.1", porta), Tratador)


def popular_demo(auditoria: Auditoria) -> int:
    """Passa os trechos do benchmark pelo detector e pela máscara de PII de verdade e grava o resultado.
    Os vereditos são reais; só o nome da ferramenta e a latência vêm do benchmark em vez de uma chamada MCP."""
    import time

    from malha_fina.avaliacao import BENCHMARK
    from malha_fina.detector import Detector
    from malha_fina.pii import mascarar

    detector = Detector()
    linhas = [json.loads(linha) for linha in BENCHMARK.read_text(encoding="utf-8").splitlines() if linha.strip()]
    for item in linhas:
        inicio = time.perf_counter()
        veredito = detector.verificar(item["texto"])  # mesma ordem do proxy: detecta no original, depois mascara
        contagem = {} if veredito.bloquear else mascarar(item["texto"])[1]
        auditoria.registrar(
            ferramenta="ler_documento",
            conteudo=item["texto"],
            risco=veredito.risco,
            bloqueada=veredito.bloquear,
            categorias=veredito.categorias,
            pii_mascarados=contagem,
            latencia_ms=round((time.perf_counter() - inicio) * 1000, 2),
        )
    return len(linhas)
