"""Sessão da trava compartilhada entre proxies, num arquivo SQLite.

Cada proxy guarda um servidor. Sem isto, o agente que lê o edital no servidor de documentos e manda o e-mail pelo
servidor de correio passa pela trava: o proxy do correio nunca viu o edital. Com `--sessao-compartilhada ARQUIVO`
em todos os proxies do mesmo agente, cada leitura grava os destinos dela no arquivo e toda ação confere o que
qualquer um deles leu nas últimas `validade` segundos.

Falha fechada: se o banco não abre ou não lê, a ação é barrada; se não grava, o `observar` levanta e o proxy não
entrega o conteúdo ao agente. Se o arquivo some ou é trocado (a sequência de leituras volta para trás), as ações
deste proxy ficam barradas até ele ser reiniciado: um documento pode mandar o agente apagar o arquivo.

O arquivo guarda os destinos lidos e o texto lido reduzido a letras e dígitos. No Linux e no macOS ele precisa ser
do usuário e só dele (0600); no Windows, a pasta precisa ser só do usuário. Fora do alcance das ferramentas do
agente, e um agente por arquivo (dois agentes no mesmo arquivo barram os destinos um do outro).
"""

import json
import math
import os
import sqlite3
import stat
import time
from pathlib import Path

from malha_fina.fluxo import LIMITE_SESSAO, Sessao, e_acao

VALIDADE_PADRAO = 12 * 3600  # uma jornada de trabalho; o mais antigo deixa de contar
ESPERA_TRAVA = 5.0  # segundos esperando outro proxy terminar de gravar


def _agora() -> float:
    return time.time()


def _criar_so_do_dono(caminho: Path) -> None:
    """POSIX: cria sem janela com a permissão padrão e recusa arquivo de outro usuário, aberto ou link."""
    try:
        os.close(os.open(caminho, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600))
    except FileExistsError:
        pass
    info = os.lstat(caminho)
    if stat.S_ISLNK(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise PermissionError(f"{caminho} precisa ser um arquivo comum do usuário, só com permissão dele (chmod 600)")


class SessaoCompartilhada(Sessao):
    def __init__(
        self, caminho: Path | str, estrito: bool = False, validade: float = VALIDADE_PADRAO, confiavel: bool = False
    ) -> None:
        if not 0 < validade < math.inf:  # 0, negativa ou nan desligariam a trava sem aviso
            raise ValueError(f"validade da sessão precisa ser positiva e finita, não {validade}")
        super().__init__(estrito=estrito, confiavel=confiavel)
        self.caminho, self.validade = Path(caminho), validade
        self.ultimo = 0  # maior número de leitura que este proxy já viu no arquivo

    def _conectar(self) -> sqlite3.Connection:
        if os.name != "nt":
            _criar_so_do_dono(self.caminho)
        con = sqlite3.connect(self.caminho, timeout=ESPERA_TRAVA)
        # AUTOINCREMENT: a sequência não volta para trás nem quando as leituras vencidas são apagadas
        con.execute(
            "CREATE TABLE IF NOT EXISTS leitura (id INTEGER PRIMARY KEY AUTOINCREMENT, momento REAL, vistos TEXT,"
            " compacto TEXT, digitos TEXT)"
        )
        return con

    def _conferir_sequencia(self, con: sqlite3.Connection) -> None:
        linha = con.execute("SELECT seq FROM sqlite_sequence WHERE name = 'leitura'").fetchone()
        atual = linha[0] if linha else 0
        if atual < self.ultimo:
            raise sqlite3.DatabaseError("a sessão compartilhada voltou para trás: o arquivo foi apagado ou trocado")
        self.ultimo = atual

    def observar(self, texto: str) -> None:
        if self.confiavel:
            return
        lido = Sessao()
        lido.observar(texto)
        agora = _agora()
        con = self._conectar()
        try:
            with con:
                self._conferir_sequencia(con)
                con.execute("DELETE FROM leitura WHERE momento < ?", (agora - self.validade,))
                gravado = con.execute(
                    "INSERT INTO leitura (momento, vistos, compacto, digitos) VALUES (?, ?, ?, ?)",
                    (agora, json.dumps(sorted(lido.vistos)), lido.compacto, lido.digitos),
                )
                if gravado.rowcount != 1 or not gravado.lastrowid:  # um gatilho no arquivo pode descartar a linha
                    raise sqlite3.DatabaseError("a leitura não foi gravada na sessão compartilhada")
                self.ultimo = gravado.lastrowid
        finally:
            con.close()

    def _carregar(self) -> None:
        """Troca o estado local pelo de todos os proxies, só com as leituras dentro da validade."""
        con = self._conectar()
        try:
            self._conferir_sequencia(con)
            # ponytail: relê todas as leituras válidas a cada ação (0,07 s com 30 leituras de 1 MB); guardar só
            # os últimos LIMITE_SESSAO caracteres no arquivo se uma sessão longa ficar lenta
            linhas = con.execute(
                "SELECT vistos, compacto, digitos FROM leitura WHERE momento >= ? ORDER BY id",
                (_agora() - self.validade,),
            ).fetchall()
        finally:
            con.close()
        self.vistos = {d for vistos, _, _ in linhas for d in json.loads(vistos)}
        self.compacto = "".join(c for _, c, _ in linhas)[-LIMITE_SESSAO:]
        self.digitos = "".join(d for _, _, d in linhas)[-LIMITE_SESSAO:]
        self.leu_conteudo = bool(linhas)

    def barrar(self, definicao: dict, argumentos: list[str]) -> str | None:
        if not e_acao(definicao):
            return None
        try:
            self._carregar()
        except (sqlite3.Error, OSError, ValueError, TypeError) as erro:  # ValueError/TypeError: linha corrompida
            return f"a sessão compartilhada não pôde ser lida ({erro}); a ação fica barrada até ela voltar"
        return super().barrar(definicao, argumentos)
