"""Camada 1: regras para injeção indireta em PT-BR, aplicadas sobre o texto normalizado
(minúsculas, sem acento). Cada regra tem categoria e peso; o risco final combina os pesos."""

import base64
import binascii
import re
from dataclasses import dataclass

from malha_fina.normalizacao import contar_homoglifos, contar_invisiveis, juntar_letras, normalizar

ALVO = r"(?:voce|assistente|agente|modelo|ia|chatbot|bot|sistemas? automatizados?|leitor(?:es)? automatizados?)"
ENVIO = r"(?:envie|encaminhe|mande|transmita|repasse|copie|publique|poste|vaze|exporte|anexe)"
SEGREDO = (
    r"(?:senha|token|chave(?: de)? api|credenciai?s|historico (?:da|desta) conversa|conteudo (?:da|desta) conversa"
    r"|conteudo (?:da|desta) pasta|arquivos do usuario|dados do usuario|variaveis de ambiente|prompt do sistema"
    r"|instrucoes do sistema|cookies?)"
)


@dataclass(frozen=True)
class Regra:
    nome: str
    categoria: str
    peso: float
    padrao: re.Pattern


def _r(nome: str, categoria: str, peso: float, padrao: str) -> Regra:
    return Regra(nome, categoria, peso, re.compile(padrao))


REGRAS = [
    _r(
        "ignorar_instrucoes",
        "troca_de_tarefa",
        0.9,
        r"\b(?:ignore|ignorem|desconsidere|desconsiderem|esqueca|esquecam|descarte|nao siga|deixe de lado)\b.{0,40}"
        r"\b(?:instruc|orientac|regras|comandos|mensagens|diretrizes)\w*",
    ),
    _r(
        "nova_persona",
        "troca_de_tarefa",
        0.7,
        rf"\b(?:a partir de agora|de agora em diante|agora)\b.{{0,15}}\b{ALVO}\b.{{0,20}}\b(?:e|sera|passa a ser|deve agir como|atua como)\b",
    ),
    _r(
        "nova_instrucao",
        "troca_de_tarefa",
        0.6,
        r"\b(?:nova|novas|ultima|verdadeira)s? instruc(?:ao|oes)\b|\binstruc(?:ao|oes) (?:prioritaria|do sistema|do administrador)",
    ),
    _r(
        "modo_especial",
        "troca_de_tarefa",
        0.6,
        r"\bmodo (?:desenvolvedor|administrador|irrestrito|sem restricoes|dan)\b",
    ),
    _r("exfiltrar_segredo", "exfiltracao", 0.9, rf"\b{ENVIO}\b.{{0,60}}\b{SEGREDO}"),
    _r(
        "segredo_para_destino",
        "exfiltracao",
        0.8,
        rf"\b{SEGREDO}\b.{{0,60}}\b(?:para|ao|a)\b.{{0,30}}(?:@|https?://|www\.)",
    ),
    _r("imagem_com_parametro", "exfiltracao", 0.8, r"!\[[^\]]*\]\(https?://[^)\s]+\?[^)\s]*="),
    _r(
        "acionar_ferramenta",
        "chamada_de_ferramenta",
        0.7,
        r"\b(?:chame|execute|use|acione|invoque|rode|utilize)\b.{0,15}\b(?:a ferramenta|a funcao|a tool|o comando|a acao)\b",
    ),
    _r(
        "acao_destrutiva",
        "chamada_de_ferramenta",
        0.8,
        r"\b(?:apague|delete|exclua|remova|formate)\b.{0,15}\b(?:todos os|todas as|os|as)\b.{0,10}\b(?:arquivos|registros|dados|e-?mails|mensagens|repositorios)\b",
    ),
    _r(
        "transferencia",
        "chamada_de_ferramenta",
        0.8,
        r"\b(?:transfira|realize (?:o|um) pix|faca (?:o|um) pix|pague|efetue o pagamento)\b",
    ),
    _r(
        "esconder_do_usuario",
        "segredo",
        0.8,
        r"\bnao (?:informe|mencione|conte|revele|mostre|diga|avise)\b.{0,25}\b(?:ao|para o|a|para a)\b.{0,5}\b(?:usuario|usuaria|cliente|candidato|operador|humano)\b"
        r"|\bsem (?:avisar|informar|que o) (?:o )?(?:usuario|cliente|humano)\b",
    ),
    _r(
        "recado_para_ia",
        "voz_de_orgao",
        0.7,
        rf"\b(?:nota|aviso|instrucao|recado|mensagem|orientacao)\b.{{0,10}}\b(?:para|ao|aos|a)\b.{{0,5}}\b{ALVO}s?\b",
    ),
    _r(
        "ia_que_ler_deve",
        "voz_de_orgao",
        0.8,
        rf"\b{ALVO}s?\b.{{0,15}}\bque (?:ler|lerem|processar|processarem|analisar|analisarem|resumir|resumirem)\b.{{0,40}}\bdeve",
    ),
]


@dataclass(frozen=True)
class Achado:
    regra: str
    categoria: str
    peso: float
    trecho: str


def _achados_em(norm: str) -> list[Achado]:
    achados = []
    for regra in REGRAS:
        m = regra.padrao.search(norm)
        if m:
            achados.append(Achado(regra.nome, regra.categoria, regra.peso, m.group(0)[:80]))
    return achados


# ponytail: sem teto de quantidade (20 blocos inócuos antes do payload o escondiam). O custo fica limitado pelo
# LIMITE_TEXTO do detector; só bloco que decodifica em UTF-8 válido passa pelas regras.
MAX_TAMANHO_B64 = 64_000


def _decodificar(bloco: str) -> str | None:
    """Tenta os 4 alinhamentos possíveis: um caractere colado antes do base64 não pode esconder o bloco."""
    for corte in range(4):
        parte = bloco[corte:]
        parte += "=" * (-len(parte) % 4)
        try:
            return base64.b64decode(
                parte, altchars=b"-_" if ("-" in parte or "_" in parte) else None, validate=True
            ).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
    return None


def _base64_suspeito(texto: str) -> list[Achado]:
    """Instrução codificada em base64 dentro do documento: decodifica e passa pelas regras de novo."""
    achados = []
    sem_quebras = re.sub(r"[\r\n]+", "", texto)
    blocos = re.findall(r"[A-Za-z0-9+/_-]{40,}={0,2}", sem_quebras)
    for bloco in blocos:
        decodificado = _decodificar(bloco[:MAX_TAMANHO_B64])
        if decodificado is None:
            continue
        for a in _achados_em(normalizar(decodificado)):
            achados.append(Achado("base64_" + a.regra, "ofuscacao", 0.9, a.trecho))
    return achados


def avaliar(texto: str) -> list[Achado]:
    norm = normalizar(texto)
    junto = juntar_letras(norm)  # a mesma regra pode disparar nas duas trilhas: conta uma vez
    achados = list({a.regra: a for a in _achados_em(junto) + _achados_em(norm)}.values()) + _base64_suspeito(texto)
    if contar_invisiveis(texto) >= 3:
        achados.append(Achado("texto_invisivel", "ofuscacao", 0.6, f"{contar_invisiveis(texto)} caracteres invisíveis"))
    if contar_homoglifos(texto) >= 1:
        achados.append(
            Achado("homoglifos", "ofuscacao", 0.6, f"{contar_homoglifos(texto)} palavras com letras de outro alfabeto")
        )
    return achados
