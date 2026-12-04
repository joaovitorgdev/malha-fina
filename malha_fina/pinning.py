"""Aprovação e pinning de ferramentas.

Cada ferramenta aprovada fica registrada com o hash da definição inteira (nome, título, descrição, schemas,
anotações). Se o servidor mudar qualquer parte depois ("rug pull"), ela some da lista até ser aprovada de novo.

Por padrão a aprovação é explícita: ferramenta nova fica pendente até alguém rodar `malha-fina aprovar`.
`confiar_no_primeiro_uso=True` (TOFU) aprova sozinha a primeira versão vista; serve para desenvolvimento e demo.
"""

import hashlib
import json
import os
import tempfile
from pathlib import Path


def impressao(definicao: dict) -> str:
    bruto = json.dumps(definicao, sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha256(bruto.encode()).hexdigest()


class Pinos:
    def __init__(self, arquivo: Path | None = None, confiar_no_primeiro_uso: bool = False):
        self.arquivo = arquivo
        self.confiar_no_primeiro_uso = confiar_no_primeiro_uso
        self.hashes: dict[str, str] = (
            json.loads(arquivo.read_text(encoding="utf-8")) if arquivo and arquivo.exists() else {}
        )
        self.pendentes: set[str] = set()

    def conferir(self, nome: str, definicao: dict) -> bool:
        """True se a ferramenta está aprovada e não mudou desde a aprovação."""
        atual = impressao(definicao)
        if nome not in self.hashes:
            if not self.confiar_no_primeiro_uso:
                self.pendentes.add(nome)
                return False
            self.aprovar(nome, definicao)
            return True
        return self.hashes[nome] == atual

    def aprovar(self, nome: str, definicao: dict) -> None:
        self.hashes[nome] = impressao(definicao)
        self.pendentes.discard(nome)
        self._salvar()

    def _salvar(self) -> None:
        # Grava atômico (arquivo temporário + replace). Dois proxies no mesmo arquivo ainda disputam a escrita:
        # use um arquivo de pinos por proxy.
        if not self.arquivo:
            return
        self.arquivo.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self.arquivo.parent, suffix=".tmp")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(self.hashes, f, indent=2, sort_keys=True)
        os.replace(tmp, self.arquivo)
