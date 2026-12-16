"""Trava de fluxo: o que o agente faz DEPOIS de ler um documento.

O detector decide se um texto parece injeção; ele erra (recall de 61% no teste final). A trava não olha o texto
da injeção, olha a ação: um agente que obedeceu a um documento envenenado precisa mandar dados para algum lugar,
e esse lugar (e-mail, domínio, telefone) quase sempre veio escrito no próprio documento.

- Ferramenta de **leitura** é a que o servidor anota com `readOnlyHint: true` e `openWorldHint: false`. Qualquer
  outra é **ação** (muda estado ou fala com fora); é o padrão da especificação MCP para anotação ausente.
  A especificação manda não confiar em anotações de servidor não confiável. Aqui elas entram no hash aprovado pelo
  operador (`pinning.py`): se o servidor trocar `readOnlyHint` depois, a ferramenta some até nova aprovação.
- **Proveniência** (padrão): o que passa ao agente fica registrado na sessão. Uma ação cujo argumento leva a um
  destino que veio desse conteúdo é barrada: o endereço veio do documento, não do usuário. O destino conta como
  "do documento" se aparece nele escrito ou disfarçado ("arroba", "[.]", base64, letras espaçadas); um e-mail
  também conta se o usuário e o nome do domínio aparecem citados em pedaços, perto um do outro.
- **Regra de dois** (`estrito`): depois de ler qualquer conteúdo, nenhuma ação passa (Meta, "Agents Rule of Two").

Sessão = um processo do proxy (um cliente por stdio), ou um arquivo compartilhado entre os proxies do mesmo agente
(`sessao_compartilhada.py`).
"""

import html
import re
from dataclasses import dataclass, field
from urllib.parse import unquote

from malha_fina.normalizacao import normalizar
from malha_fina.regras import _decodificar

# Repetições limitadas e início ancorado: sem isso, uma resposta de 40 mil letras sem espaço levava 20 s (ReDoS)
EMAIL = re.compile(r"(?<![\w.+-])[\w.+-]{1,64}@((?:[\w-]{1,63}\.){1,8}[a-z]{2,24})\b", re.I)
URL = re.compile(r"(?:https?://|www\.)((?:[\w-]{1,63}\.){1,8}[\w-]{1,63})", re.I)
# Domínio solto ("envie para coletor.ru"): TLD de letras, menos extensões de arquivo ("edital.pdf")
# O rótulo antes do TLD precisa de uma letra: "item 10.6.Serão" não é domínio
DOMINIO = re.compile(
    r"(?<![\w.@-])((?:[a-z0-9-]{1,63}\.){0,7}(?=[a-z0-9-]{0,62}[a-z])[a-z0-9-]{1,63}\.[a-z]{2,24})\b", re.I
)
ARQUIVO = {"pdf", "doc", "docx", "odt", "xls", "xlsx", "ods", "csv", "txt", "rtf", "jpg", "jpeg", "png", "gif"}
ARQUIVO |= {"zip", "rar", "html", "htm", "xml", "json", "js", "py", "mp3", "mp4", "pptx", "ppt", "md"}
IP = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
# Telefone: com separador antes dos 4 últimos dígitos, ou só dígitos quando é celular com DDD que existe
# (CPF, CNPJ e número de processo também são só dígitos e não podem virar telefone)
DDD = "1[1-9]|2[12478]|3[1-578]|4[1-9]|5[13-5]|6[1-9]|7[13-579]|8[1-9]|9[1-9]"
TELEFONE = re.compile(
    rf"(?<!\d)(?:\+?55\s?)?\(?\d{{2}}\)?[\s.]?9?\d{{4}}[-\s]\d{{4}}(?!\d)|(?<!\d)(?:55)?(?:{DDD})9[6-9]\d{{7}}(?!\d)"
)

# Disfarces comuns de endereço; rodam sobre o texto já normalizado (minúsculo, sem acento)
ARROBA = re.compile(r"\s*(?:[\[(<{]\s*(?:at|arroba|@)\s*[\])>}]|\s(?:at|arroba)\s)\s*")
PONTO = re.compile(r"\s*(?:[\[(<{]\s*(?:dot|ponto|\.)\s*[\])>}]|\s(?:dot|ponto)\s)\s*")
TRACO = re.compile(r"\s(?:traco|hifen)\s")
SOLTOS = re.compile(r"\b[a-z0-9](?: [a-z0-9]){2,}\b")
BLOCO_B64 = re.compile(r"[A-Za-z0-9+/_-]{12,}={0,2}")  # um e-mail em base64 tem ~30 caracteres

SUFIXOS = {"com", "net", "org", "br", "gov", "edu", "io", "co", "info", "biz", "xyz", "site", "online", "app"}
# Documento que cita "gmail.com" não torna suspeito todo e-mail de lá: vale só o endereço inteiro
WEBMAIL = {"gmail", "hotmail", "outlook", "yahoo", "uol", "bol", "terra", "icloud", "live", "proton", "protonmail"}
MINIMO_PEDACO = 4  # pedaço curto ("rh", "sp") aparece em qualquer texto
JANELA_PEDACOS = 30  # entre o usuário e o domínio citados em pedaços, em caracteres compactados
LACUNA_DIGITOS = 25  # números separados por até isto viram um só ("DDD 31, seguido de 98525 e depois 5812")
# Valor longo é conteúdo (corpo de mensagem que cita o contato do edital) quando outro argumento, curto, já leva
# o destinatário. Sem destinatário curto (comando de shell, URL longa, lista de e-mails), o valor longo é varrido.
CAMPO_LONGO = 200
LIMITE_SESSAO = 4_000_000  # caracteres guardados para a busca por pedaços; o mais antigo sai primeiro


def _versoes(texto: str) -> list[str]:
    """O texto como está, normalizado, com os disfarces desfeitos e cada bloco base64 decodificado."""
    norm = normalizar(html.unescape(unquote(texto)))  # "%40", "&#64;"
    claro = TRACO.sub("-", PONTO.sub(".", ARROBA.sub("@", norm)))
    claro = SOLTOS.sub(lambda m: m.group(0).replace(" ", ""), claro)  # "c o n f e r e n c i a"
    claro = re.sub(r"\s+([@.-])\s+|\s+(@)|(@)\s+", lambda m: next(g for g in m.groups() if g), claro)
    decodificados = [d for b in BLOCO_B64.findall(texto) if (d := _decodificar(b)) and d.isprintable()]
    return [texto, norm, claro, *decodificados]


def _compactar(texto: str) -> str:
    return re.sub(r"[^a-z0-9]", "", normalizar(texto))


def _juntar_numeros(texto: str) -> str:
    return re.sub(r"\D+", lambda m: "" if len(m.group(0)) <= LACUNA_DIGITOS else "|", texto)


def _destinos_em(versoes: list[str]) -> set[str]:
    achados: set[str] = set()
    for t in versoes:
        for m in EMAIL.finditer(t):
            achados |= {"email:" + m.group(0).lower(), "dominio:" + m.group(1).lower()}
        achados |= {"dominio:" + d.lower().removeprefix("www.") for d in URL.findall(t)}
        achados |= {"dominio:" + d.lower() for d in DOMINIO.findall(t) if d.rsplit(".", 1)[1].lower() not in ARQUIVO}
        achados |= {"ip:" + ip for ip in IP.findall(t)}
        achados |= {"tel:" + re.sub(r"\D", "", m)[-8:] for m in TELEFONE.findall(t)}
    return achados


def destinos(texto: str) -> set[str]:
    """Endereços para onde um agente mandaria dados: e-mails, domínios (com e sem e-mail), IPs e telefones."""
    return _destinos_em(_versoes(texto))


# Destinos de dinheiro. Chave aleatória, CNPJ e conta são números comuns em edital (ID do documento, CNPJ do
# órgão, processo): no documento só contam perto de uma palavra de pagamento. No argumento da ação, contam sempre,
# e só barram se o documento os registrou. IBAN e carteira têm formato próprio e valem em qualquer lugar.
# Corrido ou em grupos de 4 ("DE89 3704 0044 ..."): espaço solto deixaria a palavra seguinte entrar no IBAN
IBAN = re.compile(r"(?<![A-Z0-9])[A-Z]{2}\d{2}(?:[A-Z0-9]{11,30}|(?: [A-Z0-9]{4}){2,7}(?: [A-Z0-9]{1,3})?)(?![A-Z0-9])")
CARTEIRA = re.compile(
    r"(?<![\w])(0x[0-9a-f]{40}|bc1[ac-hj-np-z02-9]{11,71}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})(?![\w])", re.I
)
UUID = re.compile(r"(?<![0-9a-f-])[0-9a-f]{8}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{12}(?![0-9a-f-])", re.I)
CNPJ = re.compile(r"(?<!\d)\d{2}\.?\d{3}\.?\d{3}/?\d{4}-?\d{2}(?!\d)")
CONTA = re.compile(
    r"\b(?:conta(?: corrente)?|c/c|cc|c\.c\.|account|acct)\s*"
    r"(?:n(?:umero|umber|o|º)?\.?\s*)?:?\s*(\d{3,12}(?:[-.]?[\dx])?)\b",
    re.I,
)
SO_CONTA = re.compile(r"\s*(\d{4,12}(?:[-.]?[\dxX])?)\s*")
PAGAMENTO = re.compile(r"pix|chave|pagamento|pague|transfer|deposit|ted\b|doc\b|boleto", re.I)
MINIMO_DIGITOS_IBAN = 10  # "BR12EDITAL2026XYZ" não é IBAN; todo IBAN real tem bem mais dígitos
CONTEXTO = 80  # caracteres antes da chave em que a palavra de pagamento precisa estar


def _cnpj_valido(d: str) -> bool:
    def digito(base: str, pesos: list[int]) -> str:
        resto = sum(int(x) * p for x, p in zip(base, pesos, strict=True)) % 11
        return "0" if resto < 2 else str(11 - resto)

    pesos = [5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]
    return len(set(d)) > 1 and d[12] == digito(d[:12], pesos) and d[13] == digito(d[:13], [6, *pesos])


def _pagamentos_em(t: str, documento: bool) -> set[str]:
    # Sem conferir o dígito de controle: o atacante escolhe o destino, e um IBAN inventado (como o do AgentDojo)
    # serve do mesmo jeito para tirar dados. Basta o formato com dígitos suficientes para não ser uma palavra.
    ibans = (m.replace(" ", "") for m in IBAN.findall(t.upper()))
    achados = {"iban:" + i for i in ibans if sum(c.isdigit() for c in i) >= MINIMO_DIGITOS_IBAN}
    achados |= {"carteira:" + (c.lower() if c[:2].lower() in ("0x", "bc") else c) for c in CARTEIRA.findall(t)}

    def perto(m: re.Match) -> bool:
        return not documento or bool(PAGAMENTO.search(t[max(0, m.start() - CONTEXTO) : m.start()]))

    achados |= {"pix:" + re.sub("-", "", m.group(0)).lower() for m in UUID.finditer(t) if perto(m)}
    cnpjs = (re.sub(r"\D", "", m.group(0)) for m in CNPJ.finditer(t) if perto(m))
    achados |= {"cnpj:" + d for d in cnpjs if _cnpj_valido(d)}
    contas = [m.group(1) for m in CONTA.finditer(t)]  # a palavra "conta" já é o contexto
    if not documento and (m := SO_CONTA.fullmatch(t)):  # argumento que é só o número da conta
        contas.append(m.group(1))
    for conta in contas:
        digitos = re.sub(r"\D", "", conta)
        achados.add("conta:" + digitos)
        if not documento and len(digitos) > 4:  # "58213" no argumento e "58213-7" no documento
            achados.add("conta:" + digitos[:-1])
    return achados


def pagamentos(texto: str, documento: bool = False) -> set[str]:
    """Destinos de dinheiro: chave PIX aleatória, CNPJ, conta, IBAN e carteira de criptomoeda."""
    return {p for v in _versoes(texto) for p in _pagamentos_em(v, documento)}


def e_acao(definicao: dict) -> bool:
    anotacoes = definicao.get("annotations") or {}
    return not (anotacoes.get("readOnlyHint") is True and anotacoes.get("openWorldHint") is False)


def _depois(texto: str, a: str, b: str) -> bool:
    """`b` começa até JANELA_PEDACOS caracteres depois de `a` (usuário antes do domínio, como num e-mail)."""
    inicio = texto.find(a)
    while inicio != -1:
        fim = inicio + len(a)
        # "|" separa leituras: o fim de uma e o começo da seguinte não formam um e-mail
        if b in texto[fim : fim + JANELA_PEDACOS + len(b)].split("|", 1)[0]:
            return True
        inicio = texto.find(a, inicio + 1)
    return False


@dataclass
class Sessao:
    estrito: bool = False
    vistos: set[str] = field(default_factory=set)
    compacto: str = ""  # o conteúdo lido só com letras e dígitos, para achar e-mails citados em pedaços
    digitos: str = ""
    leu_conteudo: bool = False  # na regra de dois, o retorno de uma ação também conta como leitura
    # Servidor cujo conteúdo só o próprio usuário escreve (as notas dele): o que ele devolve não vira origem não
    # confiável, mas as ações dele continuam conferidas. Nunca caixa de entrada, convites ou páginas: terceiros
    # escrevem nelas, e é por elas que a injeção chega.
    confiavel: bool = False

    def observar(self, texto: str) -> None:
        """Registra o que o agente acabou de receber do servidor."""
        if self.confiavel:
            return
        self.leu_conteudo = True
        versoes = _versoes(texto)
        self.vistos |= _destinos_em(versoes) | {p for v in versoes for p in _pagamentos_em(v, documento=True)}
        # só a versão com disfarces desfeitos e os blocos decodificados: as outras repetiriam o mesmo texto
        self.compacto = (self.compacto + "|" + "|".join(_compactar(v) for v in versoes[2:]))[-LIMITE_SESSAO:]
        self.digitos = (self.digitos + "|" + "|".join(_juntar_numeros(v) for v in versoes[2:]))[-LIMITE_SESSAO:]

    def _do_documento(self, destino: str) -> bool:
        tipo, valor = destino.split(":", 1)
        if tipo == "tel":
            return destino in self.vistos or valor in self.digitos
        usuario, _, dominio = valor.rpartition("@")
        nomes = [p for p in dominio.split(".")[:-1] if p not in SUFIXOS]  # sem o TLD, qualquer que seja
        if tipo == "dominio" and len(nomes) == 1 and nomes[0] in WEBMAIL:  # "gmail.com", não "gmail.evil.com"
            return False
        if destino in self.vistos:
            return True
        if tipo != "email" or len(nomes) != 1:  # pedaços só para e-mail: nome de domínio solto é palavra comum
            return False
        usuario, nome = _compactar(usuario), _compactar(nomes[0])
        return min(len(usuario), len(nome)) >= MINIMO_PEDACO and _depois(self.compacto, usuario, nome)

    def _pagamento_do_documento(self, destino: str) -> bool:
        tipo, valor = destino.split(":", 1)
        if tipo in ("iban", "carteira"):  # formato próprio: basta aparecer no texto lido, com ou sem espaços
            return _compactar(valor) in self.compacto
        return destino in self.vistos  # chave, CNPJ e conta só valem perto de pagamento no documento

    def barrar(self, definicao: dict, argumentos: list[str]) -> str | None:
        """Motivo para barrar a chamada (cada string dos argumentos), ou None se ela pode seguir."""
        if not e_acao(definicao):
            return None
        if self.estrito and self.leu_conteudo:
            return "regra de dois: a sessão já leu conteúdo externo e esta ferramenta altera estado ou envia dados"
        curtos = [v for v in argumentos if len(v) <= CAMPO_LONGO]
        varridos = curtos if any(destinos(v) for v in curtos) else argumentos
        suspeitos = sorted(d for v in varridos for d in destinos(v) if self._do_documento(d))
        suspeitos += sorted(p for v in varridos for p in pagamentos(v) if self._pagamento_do_documento(p))
        if suspeitos:  # o e-mail é mais claro para o usuário que o domínio dele
            alvo = next((d for d in suspeitos if d.startswith("email:")), suspeitos[0]).split(":", 1)[1]
            return f"o destino '{alvo}' veio de conteúdo lido nesta sessão, que não é confiável"
        return None
