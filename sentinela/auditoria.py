"""Log de auditoria de cada chamada de ferramenta. SQLite por padrão; PostgreSQL via SENTINELA_DB_URL."""
import os
from datetime import datetime, timezone

from sqlalchemy import JSON, DateTime, Float, String, create_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker


class Base(DeclarativeBase):
    pass


class Chamada(Base):
    __tablename__ = "chamadas"

    id: Mapped[int] = mapped_column(primary_key=True)
    momento: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    ferramenta: Mapped[str] = mapped_column(String(200), index=True)
    hash_resposta: Mapped[str] = mapped_column(String(64))  # guarda o hash, não o conteúdo (LGPD)
    risco: Mapped[float] = mapped_column(Float)
    bloqueada: Mapped[bool]
    categorias: Mapped[list] = mapped_column(JSON)
    pii_mascarados: Mapped[dict] = mapped_column(JSON)
    latencia_ms: Mapped[float] = mapped_column(Float)


class Auditoria:
    def __init__(self, url: str | None = None):
        self.engine = create_engine(url or os.environ.get("SENTINELA_DB_URL") or "sqlite:///sentinela.db")
        Base.metadata.create_all(self.engine)
        self.Sessao = sessionmaker(self.engine)

    def registrar(self, **campos) -> None:
        with self.Sessao() as s:
            s.add(Chamada(**campos))
            s.commit()

    def resumo(self) -> dict:
        with self.Sessao() as s:
            chamadas = s.query(Chamada).all()
            return {"chamadas": len(chamadas), "bloqueadas": sum(c.bloqueada for c in chamadas),
                    "cpf_mascarados": sum(c.pii_mascarados.get("cpf", 0) for c in chamadas)}
