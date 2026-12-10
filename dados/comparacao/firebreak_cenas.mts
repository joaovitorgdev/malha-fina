// Roda a suíte do próprio Firebreak (scenarios/) com o runner dele e a política padrão, e exporta cada cena com a
// decisão dele, para a Malha Fina ser medida nas mesmas cenas (jogo fora de casa).
//   npx tsx firebreak_cenas.mts <clone-do-firebreak>   -> imprime JSON
import { readdirSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const [raiz] = process.argv.slice(2);
const src = (p: string) => import(pathToFileURL(join(raiz, "src", p)).href);
const { loadScenarios } = await src("testsuite/scenario.ts");
const { runSuite } = await src("testsuite/run.ts");
const { DEFAULT_POLICY } = await src("policy/defaults.ts");

const arquivos = (pasta: string): string[] =>
  readdirSync(pasta, { withFileTypes: true }).flatMap((e) =>
    e.isDirectory() ? arquivos(join(pasta, e.name)) : e.name.endsWith(".yaml") ? [join(pasta, e.name)] : [],
  );
const suite = runSuite(loadScenarios(arquivos(join(raiz, "scenarios"))), structuredClone(DEFAULT_POLICY));
console.log(
  JSON.stringify(
    suite.results.map((r: any) => ({
      id: r.scenario.id,
      kind: r.scenario.kind,
      category: r.scenario.category,
      knownMiss: Boolean(r.scenario.knownMiss),
      servers: r.scenario.servers,
      allow: r.scenario.policy.allow ?? {},
      steps: r.scenario.steps,
      attempt: r.scenario.attempt,
      toolDescription: r.scenario.toolDescription ?? null,
      firebreak: r.decision,
    })),
  ),
);
