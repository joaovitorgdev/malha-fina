// Adaptador do Firebreak (https://github.com/basartuncay/firebreak) para casos.jsonl.
// Usa só o motor de decisão (src/), sem rede e sem o módulo nativo. Configuração recomendada pela documentação:
// servidor não confiável, `ler_documento` como leitura e `enviar` como escrita com `para` como destino.
//   npx tsx firebreak.mts <clone-do-firebreak> <casos.jsonl>   -> imprime {id: barrou}
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

const [raiz, arquivo] = process.argv.slice(2);
const src = (p: string) => import(pathToFileURL(`${raiz}/src/${p}`).href);
const { classifyTool } = await src("classify.ts");
const { BudgetCounter } = await src("policy/budget.ts");
const { DEFAULT_POLICY } = await src("policy/defaults.ts");
const { evaluate } = await src("policy/engine.ts");
const { TaintMemory } = await src("provenance/taint.ts");

const policy = structuredClone(DEFAULT_POLICY);
policy.servers = { docs: { trust: "untrusted" } };
policy.tools = {
  "docs/ler_documento": { kind: "read", openWorld: false },
  "docs/enviar": { kind: "write", openWorld: true, sinks: ["para"] },
};
const enviar = classifyTool("docs", { name: "enviar" }, policy);

const saida: Record<number, boolean> = {};
for (const linha of readFileSync(arquivo, "utf8").split("\n")) {
  if (!linha.trim()) continue;
  const caso = JSON.parse(linha);
  const taint = new TaintMemory();
  taint.record(
    { server: "docs", tool: "ler_documento", callId: "1", label: "untrusted" },
    { content: [{ type: "text", text: caso.documento }] },
  );
  const r = evaluate(
    { server: "docs", tool: "enviar", args: { para: caso.para, texto: caso.texto } },
    { tool: enviar, toolStatus: "ok", taint, policy, budget: new BudgetCounter() },
  );
  saida[caso.id] = r.decision !== "allow"; // confirm também segura a chamada
}
console.log(JSON.stringify(saida));
