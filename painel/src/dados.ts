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
  resumo: { chamadas: number; bloqueadas: number; cpf_mascarados: number };
  chamadas: Chamada[];
}

export interface Filtro {
  soBloqueadas: boolean;
  busca: string; // procura em ferramenta e categorias
}

export function validarResposta(json: unknown): Resposta {
  const r = json as Partial<Resposta> | null;
  if (!r || typeof r !== "object" || !r.resumo || !Array.isArray(r.chamadas)) {
    throw new Error("resposta da API em formato inesperado");
  }
  return r as Resposta;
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

export function totalPii(chamadas: readonly Chamada[]): Record<string, number> {
  const total: Record<string, number> = {};
  for (const c of chamadas) {
    for (const [tipo, n] of Object.entries(c.pii_mascarados)) if (n > 0) total[tipo] = (total[tipo] ?? 0) + n;
  }
  return total;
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
