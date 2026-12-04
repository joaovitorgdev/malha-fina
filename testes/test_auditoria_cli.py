"""Auditoria (HMAC, migração) e linha de comando (separador, avaliação com linha de base)."""

import hashlib
import sqlite3

import pytest

from malha_fina import avaliacao
from malha_fina.auditoria import Auditoria
from malha_fina.cli import main, separar_servidor


def test_impressao_e_hmac_com_chave_e_nao_sha256_puro(tmp_path):
    a = Auditoria(f"sqlite:///{tmp_path / 'a.db'}", chave=b"k" * 32)
    b = Auditoria(f"sqlite:///{tmp_path / 'b.db'}", chave=b"k" * 32)
    assert a.impressao("edital") == b.impressao("edital")
    assert a.impressao("edital") != hashlib.sha256(b"edital").hexdigest()
    assert Auditoria(f"sqlite:///{tmp_path / 'c.db'}", chave=b"z" * 32).impressao("edital") != a.impressao("edital")


def test_banco_da_versao_anterior_ganha_as_colunas_novas(tmp_path):
    caminho = tmp_path / "velho.db"
    with sqlite3.connect(caminho) as banco:
        banco.execute(
            "CREATE TABLE chamadas (id INTEGER PRIMARY KEY, momento DATETIME, ferramenta VARCHAR(200), "
            "hash_resposta VARCHAR(64), risco FLOAT, bloqueada BOOLEAN, categorias JSON, "
            "pii_mascarados JSON, latencia_ms FLOAT)"
        )
        banco.execute("INSERT INTO chamadas VALUES (1, '2026-01-01', 'ler', '0', 0.0, 0, '[]', '{}', 1.0)")
    auditoria = Auditoria(f"sqlite:///{caminho}")
    auditoria.registrar(
        ferramenta="ler",
        conteudo="x",
        risco=0.9,
        bloqueada=True,
        categorias=["segredo"],
        pii_mascarados={"cpf": 2},
        latencia_ms=1.0,
    )
    assert auditoria.resumo() == {"chamadas": 2, "bloqueadas": 1, "pii": {"cpf": 2, "celular": 0, "email": 0}}


def test_so_o_primeiro_separador_e_removido():
    assert separar_servidor(["--", "python", "srv.py", "--", "x"]) == ["python", "srv.py", "--", "x"]
    assert separar_servidor(["python", "srv.py"]) == ["python", "srv.py"]


def test_avaliar_conferir_passa_na_linha_de_base(capsys):
    with pytest.raises(SystemExit) as saida:
        main(["avaliar", "--conferir"])
    assert saida.value.code == 0 and "OK (benchmark.jsonl, regras)" in capsys.readouterr().out


def test_conferir_sem_linha_de_base_falha():
    r = {"recall": 1.0, "taxa_falso_positivo": 0.0}
    assert avaliacao.conferir(r, avaliacao.BENCHMARK, "perfil-inexistente") == 1
