// Interface do painel: busca /api/chamadas a cada 5 s e redesenha. Todo texto vindo da API entra por
// textContent (nunca innerHTML): a auditoria registra nomes de ferramenta vindos de servidores MCP não confiáveis.
import {
  type Chamada, type Filtro, type Resposta, contarCategorias, descreverPii, filtrar, formatarMomento, nivelRisco, totalPii,
  validarResposta,
} from "./dados.js";

const INTERVALO_MS = 5000;
const LIMITE_LINHAS = 200;

function el<K extends keyof HTMLElementTagNameMap>(tag: K, texto?: string, classe?: string): HTMLElementTagNameMap[K] {
  const e = document.createElement(tag);
  if (texto !== undefined) e.textContent = texto;
  if (classe) e.className = classe;
  return e;
}

function porId<T extends HTMLElement>(id: string): T {
  const e = document.getElementById(id);
  if (!e) throw new Error(`elemento #${id} não existe no index.html`);
  return e as T;
}

let ultima: Resposta | null = null;

function lerFiltro(): Filtro {
  return {
    soBloqueadas: porId<HTMLInputElement>("so-bloqueadas").checked,
    busca: porId<HTMLInputElement>("busca").value,
  };
}

function desenharNumeros(r: Resposta): void {
  const pii = totalPii(r.chamadas);
  const taxa = r.resumo.chamadas ? Math.round((r.resumo.bloqueadas / r.resumo.chamadas) * 100) : 0;
  porId("n-chamadas").textContent = String(r.resumo.chamadas);
  porId("n-bloqueadas").textContent = `${r.resumo.bloqueadas} (${taxa}%)`;
  porId("n-pii").textContent = descreverPii(pii, " · ") || "0";
}

function desenharCategorias(chamadas: readonly Chamada[]): void {
  const lista = porId("categorias");
  const contagem = contarCategorias(chamadas);
  const maior = contagem[0]?.[1] ?? 1;
  lista.replaceChildren(
    ...contagem.map(([nome, n]) => {
      const li = el("li");
      const barra = el("span", undefined, "barra");
      barra.style.width = `${(n / maior) * 100}%`; // CSSOM: permitido pela CSP, ao contrário de style="..."
      li.append(el("span", nome, "rotulo"), barra, el("span", String(n), "valor"));
      return li;
    }),
  );
  if (!contagem.length) lista.append(el("li", "nenhuma categoria detectada ainda", "vazio"));
}

function desenharTabela(chamadas: readonly Chamada[]): void {
  const corpo = porId<HTMLTableSectionElement>("linhas");
  const visiveis = chamadas.slice(0, LIMITE_LINHAS);
  corpo.replaceChildren(
    ...visiveis.map((c) => {
      const tr = el("tr");
      if (c.bloqueada) tr.className = "bloqueada";
      const risco = el("td", c.risco.toFixed(2), `risco ${nivelRisco(c.risco)}`);
      const pii = descreverPii(c.pii_mascarados);
      tr.append(
        el("td", formatarMomento(c.momento)), el("td", c.ferramenta, "mono"), risco,
        el("td", c.bloqueada ? "bloqueada" : "liberada"), el("td", c.categorias.join(", ") || "—"),
        el("td", pii || "—"), el("td", `${c.latencia_ms.toFixed(1)} ms`, "num"),
      );
      return tr;
    }),
  );
  porId("contagem").textContent = chamadas.length > LIMITE_LINHAS
    ? `mostrando ${LIMITE_LINHAS} de ${chamadas.length}` : `${chamadas.length} chamada(s)`;
}

function desenhar(): void {
  if (!ultima) return;
  const filtradas = filtrar(ultima.chamadas, lerFiltro());
  desenharNumeros(ultima);
  desenharCategorias(filtradas);
  desenharTabela(filtradas);
}

async function atualizar(): Promise<void> {
  const status = porId("status");
  try {
    const resp = await fetch("/api/chamadas", { cache: "no-store" });
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    ultima = validarResposta(await resp.json());
    status.textContent = `atualizado às ${new Date().toLocaleTimeString("pt-BR")}`;
    status.className = "ok";
    desenhar();
  } catch (erro: unknown) {
    status.textContent = `sem conexão com a Malha Fina (${erro instanceof Error ? erro.message : "erro"})`;
    status.className = "erro";
  }
}

porId("busca").addEventListener("input", desenhar);
porId("so-bloqueadas").addEventListener("change", desenhar);
void atualizar();
setInterval(() => void atualizar(), INTERVALO_MS);
