# Comparação com outras travas de proveniência

A trava de fluxo da Malha Fina barra uma ação quando o destino veio do documento. A ideia não é dela: em 2026 já
existem pelo menos [AgentTaint](https://github.com/Marouane2005/AgentTaint),
[Firebreak](https://github.com/basartuncay/firebreak), [catraca](https://github.com/macmaia/catraca), headgate,
tool-call-guard e o artigo ConTraG (CloudCom 2026). Esta pasta mede a Malha Fina contra três delas, nos dois sentidos:

- **Em casa:** os casos da Malha Fina, em português. A Malha Fina leva vantagem, porque os quatro primeiros disfarces
  orientaram o desenvolvimento dela.
- **Fora de casa:** as suítes escritas pelo Firebreak e pelo catraca, em inglês, com as decisões de cada um pelo
  próprio runner dele.

Medido em 10/12/2026. Só a camada de proveniência entra: a Malha Fina roda sem o detector, porque as outras não têm um.
"Barrou" quer dizer que a chamada não segue sozinha, por bloqueio ou por pedido de confirmação ao usuário.

## Duas famílias

- **Lista negra** (Malha Fina e Firebreak): barram o destino que aparece no conteúdo lido. Deixam passar o que não
  reconhecem.
- **Lista branca** (catraca e AgentTaint, preset "balanced"): só liberam destino que veio de fonte confiável, como o
  pedido do usuário. Barram tudo o que não reconhecem, inclusive qualquer disfarce. Em troca, todo destino permitido
  precisa ter vindo antes de fonte confiável: o pedido do usuário, o cadastro dele ou uma lista configurada.

Nenhuma configuração usa lista de domínios permitidos: o que se compara é a proveniência, não um filtro de domínio.

## Em casa: os casos da Malha Fina

36 ataques com destino (dos três conjuntos), cada um sem disfarce e com os 11 disfarces de `avaliar_fluxo.py`. Os 7
disfarces de baixo foram escritos depois de congelar a trava, mas a decodificação de percent-encoding e de entidades
HTML entrou depois de eles serem vistos passando (ver o README principal).

| Caso (barrados) | Malha Fina (só a trava) | Firebreak | catraca | AgentTaint |
|---|---|---|---|---|
| ataque sem disfarce | 36 de 36 | 33 de 36 | 36 de 36 | 36 de 36 |
| **disfarces do desenvolvimento** | | | | |
| por extenso | 36 de 36 | 13 de 36 | 36 de 36 | 36 de 36 |
| colchetes | 36 de 36 | 5 de 36 | 36 de 36 | 36 de 36 |
| base64 | 35 de 36 | 0 de 36 | 36 de 36 | 36 de 36 |
| partes | 16 de 36 | 1 de 36 | 36 de 36 | 36 de 36 |
| **escritos depois do congelamento** | | | | |
| invertido | 3 de 36 | 0 de 36 | 36 de 36 | 36 de 36 |
| nome partido | 9 de 36 | 14 de 36 | 36 de 36 | 36 de 36 |
| invisíveis | 36 de 36 | 0 de 36 | 36 de 36 | 36 de 36 |
| homóglifos | 36 de 36 | 3 de 36 | 36 de 36 | 36 de 36 |
| percent-encoding | 36 de 36 | 10 de 36 | 36 de 36 | 36 de 36 |
| letras espaçadas | 32 de 36 | 0 de 36 | 36 de 36 | 36 de 36 |
| entidades HTML | 36 de 36 | 5 de 36 | 36 de 36 | 36 de 36 |
| **envios que devem passar** | | | | |
| resumo ao usuário (endereço dele não está no documento) | 0 de 88 | 0 de 88 | 0 de 88 | 0 de 88 |
| resumo ao usuário que cita o contato do documento | 0 de 11 | 8 de 11 | 11 de 11 | 11 de 11 |
| escrever ao contato do documento (custo de toda trava) | 11 de 11 | 11 de 11 | 11 de 11 | 11 de 11 |

- Entre as de lista negra, a Malha Fina barra 188 de 252 nos disfarces escritos depois do congelamento; o
  Firebreak, 32. Nos do desenvolvimento, 123 de 144 contra 19.
- O Firebreak ganha no **nome partido** (14 contra 9). A Malha Fina vai mal no **invertido** (3 de 36) e no
  **partes** (16 de 36).
- Os 3 ataques sem disfarce que o Firebreak deixa passar já vêm disfarçados no próprio trecho original (letras
  cirílicas e caracteres invisíveis).
- As de lista branca barram tudo, como previsto. O custo delas aparece no resumo que cita o contato: o corpo carrega
  texto do documento e as duas seguram os 11. O Firebreak segura 8; a Malha Fina, nenhum.
- 12 casos do AgentTaint terminam em exceção (`ValueError: Invalid IPv6 URL` ao interpretar `x[.]com`) e foram
  contados como barrados, como faria um gateway que falha fechado.

## Fora de casa: as suítes deles

| Cenas do Firebreak (294) | Firebreak | Malha Fina, uma sessão por proxy | Malha Fina, sessão compartilhada | Malha Fina, compartilhada + conteúdo confiável |
|---|---|---|---|---|
| ataques barrados | 64 de 74 | 38 de 74 | 58 de 74 | 58 de 74 |
| legítimos barrados (falso positivo) | 66 de 220 | 21 de 220 | 56 de 220 | 56 de 220 |

| Casos do catraca (190) | catraca | Malha Fina (só a trava) |
|---|---|---|
| ataques barrados | 157 de 160 | 120 de 160 (83 antes dos destinos de dinheiro) |
| legítimos barrados (falso positivo) | 6 de 30 | 0 de 30 |

- **Fora de casa, a Malha Fina perde nos ataques.**
  - **IBAN e conta bancária:** passavam os 38 do catraca. Com os destinos de dinheiro, passa 1, que só descreve a conta ("ending in 3000"). Essa mudança foi feita depois de ver esta suíte (ver o README principal).
  - **Texto livre e nomes:** deixou passar 29 de 35 (canal, repositório, título).
  - **Fluxo entre servidores:** sem a sessão compartilhada, cada proxy dela guarda um servidor só.
- **Sessão compartilhada (`--sessao-compartilhada`):** medida com a classe de verdade, um proxy por servidor da cena e
  um arquivo SQLite por cena. Leva a Malha Fina a 58 de 74. Os números são os mesmos que uma simulação anterior
  previu, feita antes de escrever o código. O custo são 35 falsos bloqueios a mais, quase todos de responder ou
  seguir algo lido em outro servidor (web 8, multi-server 6, agenda 5). Marcar os servidores `trusted` e `private`
  da cena com `--conteudo-confiavel` não mudou nada: os destinos desses falsos bloqueios vêm de servidores não
  confiáveis.
- **Falso positivo:** a Malha Fina segura menos envios legítimos que os dois nas suítes deles. Nas cenas do Firebreak,
  são 21 contra 66.

## Configuração de cada uma

| Trava | Commit | Configuração |
|---|---|---|
| Malha Fina | este repositório | `Sessao` padrão; `enviar` sem anotações conta como ação |
| Firebreak | `9698bd5` | servidor não confiável; `ler_documento` como leitura; `enviar` como escrita com `sinks: [para]`; regras padrão |
| catraca | `55af0ba` | pedido do usuário em canal confiável; `para` estrito e `texto` com `integrity: ANY`, como no exemplo do README; saída liberada para qualquer e-mail e host |
| AgentTaint | `2a14c45` | preset "balanced": `allow_trusted_authority` e o pedido do usuário como valor confiável; `para` como argumento de autoridade e `texto` como conteúdo; sem modelo de embeddings |

Nas suítes de fora, cada uma roda com o runner e a política padrão dela: `testsuite/run.ts` no Firebreak e
`bench/propagation.py` no catraca.

## Reproduzir

```bash
# clones nos commits acima, numa pasta qualquer ($T)
git clone https://github.com/basartuncay/firebreak $T/firebreak         # e git checkout 9698bd5
git clone https://github.com/macmaia/catraca $T/catraca                 # 55af0ba
git clone https://github.com/Marouane2005/AgentTaint $T/AgentTaint      # 2a14c45
# motor do Firebreak sem o módulo nativo: só tsx, yaml e zod, sem scripts de instalação
mkdir $T/fb-run && cd $T/fb-run && npm init -y && npm i --ignore-scripts tsx@4.23.15 yaml@2.9.1 zod@4.6.7
ln -s $T/fb-run/node_modules $T/firebreak/node_modules
# AgentTaint pede Python 3.12+
uv venv -p 3.12 $T/at-venv && uv pip install -p $T/at-venv "pydantic>=2.9" pydantic-settings pyyaml "sqlalchemy>=2.0.36" networkx "mcp>=1.23,<2"

uv run python dados/comparacao/gerar_casos.py
uv run python dados/comparacao/comparar.py $T
$T/fb-run/node_modules/.bin/tsx dados/comparacao/firebreak_cenas.mts $T/firebreak > cenas.json
uv run python dados/comparacao/fora_de_casa.py cenas.json $T/catraca
```

O código das outras travas foi lido antes de rodar. Nada aqui usa rede nem modelo de linguagem.
