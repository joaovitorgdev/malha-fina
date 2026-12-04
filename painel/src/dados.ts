// Tipos da API e funções puras do painel (sem DOM), para poderem ser testadas com node --test.

export interface Chamada {
  id: number;
  momento: string;
  ferramenta: string;
  risco: number;
  bloqueada: boolean;
  categorias: string[];
  pii_mascarados: Record<string, number>;
  latencia_ms: number;
}

export interface Resposta {
  /** Totais de toda a auditoria (calculados no banco); `chamadas` abaixo traz só as mais recentes. */
  resumo: { chamadas: number; bloqueadas: number; pii: Record<string, number> };
  chamadas: Chamada[];
}

export interface Filtro {
  soBloqueadas: boolean;
  busca: string; // procura em ferramenta e categorias
}

const ehObjeto = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const ehContagem = (v: unknown): v is Record<string, number> =>
  ehObjeto(v) && Object.values(v).every((n) => typeof n === "number");

function ehChamada(v: unknown): v is Chamada {
  return ehObjeto(v) && typeof v.id === "number" && typeof v.momento === "string" && typeof v.ferramenta === "string"
    && typeof v.risco === "number" && typeof v.bloqueada === "boolean" && typeof v.latencia_ms === "number"
    && Array.isArray(v.categorias) && v.categorias.every((k) => typeof k === "string") && ehContagem(v.pii_mascarados);
}

/** Confere o formato inteiro, linha a linha: o painel não desenha dado que não entende. */
export function validarResposta(json: unknown): Resposta {
  const r = ehObjeto(json) ? json : null;
  const resumo = r && ehObjeto(r.resumo) ? r.resumo : null;
  if (!r || !resumo || typeof resumo.chamadas !== "number" || typeof resumo.bloqueadas !== "number"
      || !ehContagem(resumo.pii) || !Array.isArray(r.chamadas) || !r.chamadas.every(ehChamada)) {
    throw new Error("resposta da API em formato inesperado");
  }
  return r as unknown as Resposta;
}

export function filtrar(chamadas: readonly Chamada[], filtro: Filtro): Chamada[] {
  const termo = filtro.busca.trim().toLowerCase();
  return chamadas.filter(
    (c) =>
      (!filtro.soBloqueadas || c.bloqueada) &&
      (!termo || c.ferramenta.toLowerCase().includes(termo) || c.categorias.some((k) => k.toLowerCase().includes(termo))),
  );
}

/** Quantas chamadas caíram em cada categoria, da mais comum para a menos comum. */
export function contarCategorias(chamadas: readonly Chamada[]): [string, number][] {
  const contagem = new Map<string, number>();
  for (const c of chamadas) {
    for (const k of c.categorias) contagem.set(k, (contagem.get(k) ?? 0) + 1);
  }
  return [...contagem].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
}

/** "2 cpf, 1 celular"; tipos com zero ficam de fora (o mascarador devolve todos os tipos, mesmo sem achado). */
export function descreverPii(contagem: Record<string, number>, separador = ", "): string {
  return Object.entries(contagem).filter(([, n]) => n > 0).map(([tipo, n]) => `${n} ${tipo}`).join(separador);
}

export function nivelRisco(risco: number): "alto" | "medio" | "baixo" {
  if (risco >= 0.5) return "alto";
  if (risco >= 0.2) return "medio";
  return "baixo";
}

export function formatarMomento(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString("pt-BR", { dateStyle: "short", timeStyle: "medium" });
}
