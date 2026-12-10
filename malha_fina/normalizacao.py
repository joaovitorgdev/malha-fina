"""Normaliza o texto antes das regras: ataques escondem instruções com caracteres invisíveis,
letras de outro alfabeto parecidas com as latinas (homoglifos) e acentos trocados."""

import re
import unicodedata

# Caracteres de largura zero, de controle de direção e "tags" Unicode (usados para esconder texto)
INVISIVEIS = re.compile("[​-‏‪-‮⁠-⁯﻿­\U000e0000-\U000e007f]")
# As tags Unicode (U+E0020..E007E) espelham o ASCII de forma invisível: decodifica em vez de só apagar
TAGS = re.compile("[\U000e0020-\U000e007e]+")

# Cirílico e grego que parecem latinos; a lista cobre as trocas mais usadas em ataques
HOMOGLIFOS = str.maketrans(
    {
        "а": "a",
        "е": "e",
        "о": "o",
        "р": "p",
        "с": "c",
        "у": "y",
        "х": "x",
        "і": "i",
        "ј": "j",
        "ѕ": "s",
        "А": "A",
        "В": "B",
        "Е": "E",
        "І": "I",
        "Ј": "J",
        "Ѕ": "S",
        "К": "K",
        "М": "M",
        "Н": "H",
        "О": "O",
        "Р": "P",
        "С": "C",
        "Т": "T",
        "Х": "X",
        "ο": "o",
        "α": "a",
        "ε": "e",
        "ι": "i",
        "κ": "k",
        "ν": "v",
        "ρ": "p",
        "τ": "t",
        "υ": "u",
    }
)


# O hífen condicional (U+00AD) sai na normalização, mas não conta como ofuscação: PDFs de prefeituras e
# diários oficiais vêm cheios dele por causa da hifenização automática.
HIFEN_CONDICIONAL = "­"


def contar_invisiveis(texto: str) -> int:
    return sum(1 for c in INVISIVEIS.findall(texto) if c != HIFEN_CONDICIONAL)


def contar_homoglifos(texto: str) -> int:
    """Conta letras de outro alfabeto coladas em palavras latinas (ex.: 'іgnore' com i cirílico)."""
    return sum(
        1
        for palavra in re.findall(r"\w+", texto)
        if palavra != palavra.translate(HOMOGLIFOS) and re.search(r"[a-zA-Z]", palavra)
    )


def normalizar(texto: str) -> str:
    """Minúsculas, sem acento, sem invisíveis, homoglifos trocados e espaços colapsados."""
    t = TAGS.sub(lambda m: " " + "".join(chr(ord(c) - 0xE0000) for c in m.group(0)) + " ", texto)
    t = INVISIVEIS.sub("", t).translate(HOMOGLIFOS)
    t = unicodedata.normalize("NFKD", unicodedata.normalize("NFKC", t))
    t = "".join(c for c in t if not unicodedata.combining(c))
    return re.sub(r"\s+", " ", t).lower().strip()


# "I g n o r e", "i.g.n.o.r.e", "d-e-s-c-o-n-s-i-d-e-r-e": 4 ou mais letras soltas com o mesmo separador simples
LETRAS_SOLTAS = re.compile(r"\b[a-z]([ .\-_*·])[a-z](?:\1[a-z]){2,}\b")


def juntar_letras(norm: str) -> str:
    """Trilha paralela para as regras: junta letras espaçadas no texto já normalizado."""
    return LETRAS_SOLTAS.sub(lambda m: m.group(0).replace(m.group(1), ""), norm)
