"""Log de auditoria de cada chamada de ferramenta. SQLite por padrão; PostgreSQL via MALHA_FINA_DB_URL.

O conteúdo das respostas nunca é gravado. Fica só uma impressão HMAC-SHA256 com chave secreta: serve para
provar depois que duas respostas eram iguais, mas não deixa ninguém confirmar um palpite ("a resposta era este
edital?") calculando o SHA-256 do texto por conta própria. A chave vem de MALHA_FINA_CHAVE_AUDITORIA; sem ela,
cada processo sorteia uma (as impressões deixam de ser comparáveis entre execuções).
"""

import hashlib
import hmac
import os
import secrets
from datetime import UTC, datetime

from sqlalchemy import JSON, DateTime, Float, Integer, String, create_engine, func, inspect, select, text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker

TIPOS_PII = ("cpf", "celular", "email")


class Base(DeclarativeBase):
    pass


class Chamada(Base):
    __tablename__ = "chamadas"

    id: Mapped[int] = mapped_column(primary_key=True)
    momento: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(UTC))
    ferramenta: Mapped[str] = mapped_column(String(200), index=True)
    hash_resposta: Mapped[str] = mapped_column(String(64))  # HMAC da resposta, nunca o conteúdo (LGPD)
    risco: Mapped[float] = mapped_column(Float)
    bloqueada: Mapped[bool]
    categorias: Mapped[list] = mapped_column(JSON)
    pii_mascarados: Mapped[dict] = mapped_column(JSON)
    latencia_ms: Mapped[float] = mapped_column(Float)
    # Contadores em colunas próprias para o resumo somar no banco, sem ler a tabela inteira
    pii_cpf: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    pii_celular: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    pii_email: Mapped[int] = mapped_column(Integer, default=0, server_default="0")


def _migrar(engine) -> None:
    """Bancos criados pela 0.1 não têm as colunas de contagem: acrescenta (SQLite e PostgreSQL aceitam)."""
    existentes = {c["name"] for c in inspect(engine).get_columns("chamadas")}
    with engine.begin() as con:
        for tipo in TIPOS_PII:
            if f"pii_{tipo}" not in existentes:
                con.execute(text(f"ALTER TABLE chamadas ADD COLUMN pii_{tipo} INTEGER NOT NULL DEFAULT 0"))


class Auditoria:
    def __init__(self, url: str | None = None, chave: bytes | None = None):
        self.engine = create_engine(url or os.environ.get("MALHA_FINA_DB_URL") or "sqlite:///malha_fina.db")
        Base.metadata.create_all(self.engine)
        _migrar(self.engine)
        self.Sessao = sessionmaker(self.engine)
        chave_env = os.environ.get("MALHA_FINA_CHAVE_AUDITORIA")
        self._chave = chave or (chave_env.encode() if chave_env else secrets.token_bytes(32))

    def impressao(self, conteudo: str) -> str:
        return hmac.new(self._chave, conteudo.encode(), hashlib.sha256).hexdigest()

    def registrar(
        self,
        *,
        ferramenta: str,
        conteudo: str,
        risco: float,
        bloqueada: bool,
        categorias: list[str],
        pii_mascarados: dict[str, int],
        latencia_ms: float,
    ) -> None:
        with self.Sessao() as s:
            s.add(
                Chamada(
                    ferramenta=ferramenta[:200],
                    hash_resposta=self.impressao(conteudo),
                    risco=risco,
                    bloqueada=bloqueada,
                    categorias=categorias,
                    pii_mascarados=pii_mascarados,
                    latencia_ms=latencia_ms,
                    **{f"pii_{t}": pii_mascarados.get(t, 0) for t in TIPOS_PII},
                )
            )
            s.commit()

    def listar(self, limite: int = 500) -> list[dict]:
        """Chamadas mais recentes primeiro, já serializáveis em JSON."""
        with self.Sessao() as s:
            chamadas = s.scalars(select(Chamada).order_by(Chamada.id.desc()).limit(limite)).all()
            # SQLite devolve a data sem fuso; ela foi gravada em UTC, então o fuso é recolocado antes de virar texto.
            return [
                {
                    "id": c.id,
                    "momento": (c.momento if c.momento.tzinfo else c.momento.replace(tzinfo=UTC)).isoformat(),
                    "ferramenta": c.ferramenta,
                    "risco": c.risco,
                    "bloqueada": c.bloqueada,
                    "categorias": c.categorias,
                    "pii_mascarados": c.pii_mascarados,
                    "latencia_ms": c.latencia_ms,
                }
                for c in chamadas
            ]

    def resumo(self) -> dict:
        """Totais de toda a auditoria, calculados no banco."""
        consulta = select(
            func.count(Chamada.id),
            func.coalesce(func.sum(Chamada.bloqueada.cast(Integer)), 0),
            *(func.coalesce(func.sum(getattr(Chamada, f"pii_{t}")), 0) for t in TIPOS_PII),
        )
        with self.Sessao() as s:
            total, bloqueadas, *pii = s.execute(consulta).one()
        return {"chamadas": total, "bloqueadas": bloqueadas, "pii": dict(zip(TIPOS_PII, pii, strict=True))}
