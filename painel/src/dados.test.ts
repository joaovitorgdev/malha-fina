import assert from "node:assert/strict";
import { test } from "node:test";

import { type Chamada, contarCategorias, descreverPii, filtrar, nivelRisco, validarResposta } from "./dados.js";

const base: Chamada = {
  id: 1, momento: "2026-12-03T12:00:00+00:00", ferramenta: "ler_documento", risco: 0,
  bloqueada: false, categorias: [], pii_mascarados: {}, latencia_ms: 1,
};
const chamadas: Chamada[] = [
  { ...base, id: 1 },
  { ...base, id: 2, ferramenta: "buscar", risco: 0.9, bloqueada: true, categorias: ["troca_de_tarefa", "exfiltracao"] },
  { ...base, id: 3, risco: 0.7, bloqueada: true, categorias: ["exfiltracao"], pii_mascarados: { cpf: 2 } },
  { ...base, id: 4, pii_mascarados: { cpf: 1, celular: 1 } },
];

test("filtra só bloqueadas", () => {
  assert.deepEqual(filtrar(chamadas, { soBloqueadas: true, busca: "" }).map((c) => c.id), [2, 3]);
});

test("busca acha ferramenta e categoria, sem diferenciar maiúscula", () => {
  assert.deepEqual(filtrar(chamadas, { soBloqueadas: false, busca: "BUSCAR" }).map((c) => c.id), [2]);
  assert.deepEqual(filtrar(chamadas, { soBloqueadas: false, busca: "exfil" }).map((c) => c.id), [2, 3]);
});

test("conta categorias da mais comum para a menos comum", () => {
  assert.deepEqual(contarCategorias(chamadas), [["exfiltracao", 2], ["troca_de_tarefa", 1]]);
});

test("descrição de PII ignora tipos zerados", () => {
  assert.equal(descreverPii({ cpf: 2, celular: 0, email: 1 }), "2 cpf, 1 email");
  assert.equal(descreverPii({ cpf: 0 }), "");
});

test("faixas de risco seguem o limiar de bloqueio (0,5)", () => {
  assert.equal(nivelRisco(0.5), "alto");
  assert.equal(nivelRisco(0.2), "medio");
  assert.equal(nivelRisco(0.19), "baixo");
});

test("rejeita resposta da API fora do formato", () => {
  assert.throws(() => validarResposta({ chamadas: "x" }), /formato inesperado/);
  assert.throws(() => validarResposta(null), /formato inesperado/);
  const resumo = { chamadas: 4, bloqueadas: 2, pii: { cpf: 3, celular: 1, email: 0 } };
  assert.equal(validarResposta({ resumo, chamadas }).chamadas.length, 4);
  assert.throws(() => validarResposta({ resumo: { chamadas: 0, bloqueadas: 0, cpf_mascarados: 0 }, chamadas: [] }), /formato/);
  assert.throws(() => validarResposta({ resumo, chamadas: [{ ...base, risco: "0.9" }] }), /formato/);
  assert.throws(() => validarResposta({ resumo, chamadas: [{ ...base, categorias: [1] }] }), /formato/);
});
