"""Pinning de ferramentas: guarda o hash da definição inteira (nome, título, descrição, schemas,
anotações) na primeira vez que a ferramenta é aprovada. Se o servidor mudar qualquer parte depois
("rug pull"), a ferramenta fica de fora até alguém apagar o pino dela."""
import hashlib
import json
import os
import tempfile
from pathlib import Path


def impressao(definicao: dict) -> str:
    bruto = json.dumps(definicao, sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha256(bruto.encode()).hexdigest()


class Pinos:
    def __init__(self, arquivo: Path | None = None):
        self.arquivo = arquivo
        self.hashes: dict[str, str] = json.loads(arquivo.read_text(encoding="utf-8")) if arquivo and arquivo.exists() else {}

    def conferir(self, nome: str, definicao: dict) -> bool:
        """True se a ferramenta é nova (e fica fixada) ou não mudou; False se mudou desde que foi fixada."""
        atual = impressao(definicao)
        if nome not in self.hashes:
            self.hashes[nome] = atual
            self._salvar()
            return True
        return self.hashes[nome] == atual

    def _salvar(self) -> None:
        # ponytail: grava atômico (temp + replace); dois proxies no mesmo arquivo ainda disputam, use um arquivo por proxy
        if not self.arquivo:
            return
        fd, tmp = tempfile.mkstemp(dir=self.arquivo.parent, suffix=".tmp")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(self.hashes, f, indent=2, sort_keys=True)
        os.replace(tmp, self.arquivo)
