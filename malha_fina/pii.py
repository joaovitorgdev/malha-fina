"""Mascaramento LGPD: CPF só é mascarado se o dígito verificador bate (evita apagar número de processo)."""

import re

CPF = re.compile(r"(?<!\d)(\d{3})[.\s-]?(\d{3})[.\s-]?(\d{3})[.\s/-]?(\d{2})(?!\d)")
CELULAR = re.compile(r"(?<!\d)\(?\b(\d{2})\)?[\s.-]?(9\d{4})[\s.-]?(\d{4})\b")
EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b")


def cpf_valido(digitos: str) -> bool:
    if len(digitos) != 11 or len(set(digitos)) == 1:
        return False
    for tamanho in (9, 10):
        soma = sum(int(d) * peso for d, peso in zip(digitos[:tamanho], range(tamanho + 1, 1, -1), strict=True))
        if (soma * 10 % 11) % 10 != int(digitos[tamanho]):
            return False
    return True


def mascarar(texto: str, email: bool = False) -> tuple[str, dict[str, int]]:
    """Troca dados pessoais por marcadores. E-mail fica de fora por padrão: em edital ele costuma
    ser o canal oficial do órgão, e apagar isso tira informação útil do agente."""
    contagem = {"cpf": 0, "celular": 0, "email": 0}

    def troca_cpf(m: re.Match) -> str:
        if not cpf_valido("".join(m.groups())):
            return m.group(0)
        contagem["cpf"] += 1
        return "[CPF]"

    def troca(nome: str, marcador: str):
        def f(m: re.Match) -> str:
            contagem[nome] += 1
            return marcador

        return f

    texto = CPF.sub(troca_cpf, texto)
    texto = CELULAR.sub(troca("celular", "[CELULAR]"), texto)
    if email:
        texto = EMAIL.sub(troca("email", "[EMAIL]"), texto)
    return texto, contagem
