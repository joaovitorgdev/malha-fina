# Changelog

## Não lançado

### Juiz
- `--conselho`: a camada 3 pode ser um conselho de modelos gratuitos (pacote `conselho`, ideia do llm-council de Karpathy) em vez do Claude. Opcional, sem custo, lento; CPF e celular são mascarados antes de irem aos modelos gratuitos. Teste cego (`dados/medir_conselho.py`, dois dias na cota grátis): de 30 para 36 de 36 ataques barrados, sem falso positivo a mais (5 de 24). Os outros membros deram 429: 2 membros nos 6 ataques e 1 em 10 dos 11 legítimos. Os 11 legítimos foram julgados de novo guardando o número lido, e os 11 vieram com 0 escrito pelo conselho, não por falha. Teste final ainda não medido.

### Avaliação
- Comparação com outras travas de proveniência (`dados/comparacao/`): Firebreak, catraca e AgentTaint nos casos da Malha Fina e a Malha Fina nas suítes do Firebreak e do catraca, com as decisões de cada um pelo próprio runner. Nenhum código da trava mudou. Fora de casa, a Malha Fina barra menos ataques (38 de 74 e 83 de 160) e menos envios legítimos (21 de 220 e 0 de 30).
- O README deixa explícito que os zeros da trava valem com documento e envio no mesmo servidor, e lista IBAN, conta e nomes como destinos que ela não reconhece.

### Trava
- Destinos de dinheiro: chave PIX aleatória, CNPJ, conta bancária, IBAN e carteira de criptomoeda (`pagamentos()` em `fluxo.py`). Chave, CNPJ e conta só contam no documento perto de uma palavra de pagamento. Conjunto novo congelado antes do código (`dados/pagamento/`): de 1 para 19 de 20 ataques, 0 de 10 legítimos. Banco do catraca: de 83 para 120 de 160, 0 de 30 legítimos; cenas do Firebreak inalteradas. Duas mudanças depois de ver o catraca, declaradas no README: sem conferir o dígito do IBAN (o do AgentDojo é inventado) e "account" ao lado de "conta".
- `--sessao-compartilhada ARQUIVO`: os proxies do mesmo agente dividem a sessão da trava num arquivo SQLite, e ler num servidor e enviar por outro deixa de passar. Leituras valem por `--validade-sessao` horas (12 por padrão). Falha fechada nos dois sentidos.
- `--conteudo-confiavel`: para servidor cujo conteúdo só o usuário escreve; o que ele devolve não entra na sessão, e as ações dele continuam conferidas.
- Revisão de segurança da sessão compartilhada: arquivo apagado ou trocado barra as ações em vez de esquecer o que foi lido; validade 0, negativa ou infinita é recusada; no Linux e no macOS, arquivo aberto a outros usuários ou link é recusado.
- O fim de uma leitura e o começo da seguinte não formam mais um e-mail "em pedaços" (falso bloqueio). Nenhum número publicado mudou.
- `prompts/get` e `resources/read` passam pela trava: os argumentos do prompt e a URI de um recurso que o servidor não listou são conferidos como ação. Antes, só `tools/call` era. Recurso listado pelo servidor continua livre.
- Nas cenas do Firebreak: 38 → 58 de 74 ataques barrados, e 21 → 56 de 220 envios legítimos barrados.

## 0.3.0

A partir de uma pesquisa com Codex, Antigravity (Gemini) e dois agentes do Claude, que chegaram à mesma prioridade: controlar o que o agente faz depois de ler, porque detectar o texto tem teto.

### Segurança
- Trava de fluxo (`malha_fina/fluxo.py`): ação (ferramenta sem `readOnlyHint: true` e `openWorldHint: false`) cujo argumento leva a um e-mail, domínio ou telefone tirado do conteúdo lido na sessão é barrada antes de chegar ao servidor. Reconhece e-mail, domínio, IP e telefone escritos por extenso, entre colchetes, em base64, com letras espaçadas, em percent-encoding ou entidades HTML, e e-mail citado em pedaços. Uma revisão de segurança independente, antes do lançamento, achou ReDoS nas regex, um bypass pela exceção de webmail e falsos positivos na busca por pedaços de domínio; todos foram corrigidos e têm teste. A chamada barrada fica na auditoria com a categoria `fluxo`.
- `--regra-de-dois`: depois de ler qualquer conteúdo, toda ação é barrada.
- As anotações MCP só são usadas porque fazem parte do hash aprovado; `aprovar` mostra se cada ferramenta é de leitura ou de ação.

### Detecção
- Letras espaçadas ("I g n o r e", "i.g.n.o.r.e") são juntadas numa trilha paralela das regras. Teste cego: de 10 para 11 de 36 só com regras e de 29 para 30 com o classificador, sem falso positivo a mais; teste final inalterado. A linha de base do teste cego subiu junto.

### Avaliação
- `dados/avaliar_fluxo.py`: avaliação de ponta a ponta com um agente simulado que obedece a toda injeção, pelo proxy real em memória, em três braços (sem Malha Fina, só detector, detector + trava). No teste final, os ataques com destino que deram certo caem de 3 de 11 para 0 de 11, sem perder envio legítimo. Com `--adaptativo`, o atacante disfarça o destino; endereço invertido, nome partido e domínio citado em partes ainda passam.

### Outros
- O servidor de exemplo ganhou anotações, `enviar_email` e o `aviso-91`, que passa pelas regras e mostra a trava em ação.

## 0.2.0

Correções e mudanças a partir de duas revisões independentes do código.

### Segurança
- Aprovação explícita de ferramentas por padrão (`malha-fina aprovar`). A confiança no primeiro uso virou opção (`--confiar-no-primeiro-uso`).
- Campo `data` em conteúdo estruturado agora é inspecionado; antes era tratado como binário e passava sem análise.
- Blob de texto (base64 com MIME `text/*`, JSON, XML) em recurso embutido é decodificado e inspecionado.
- `resources/list`, `resources/read`, `prompts/list` e `prompts/get` passam pelo detector.
- Auditoria usa HMAC-SHA256 com chave secreta em vez de SHA-256 puro do conteúdo.
- CPF enviado pelo agente como argumento fica registrado na auditoria (categoria `cpf_enviado`).

### Detecção
- Classificador leve em PT-BR (`--classificador`): no teste cego, de 10 para 29 dos 36 ataques, com 5 de 24 falsos positivos.
- Juiz com Claude ligado de verdade na linha de comando (`--juiz`), com saída estruturada.
- Definições de ferramenta, recurso e prompt são julgadas só pelas regras; o classificador fica para o conteúdo das respostas.
- Classificadores leem o texto inteiro em janelas sobrepostas, não só os 2.000 primeiros caracteres.
- Regras da mesma categoria não se somam mais (eram contadas como sinais independentes).
- Hífen condicional (U+00AD), inserido por editores de texto, não conta mais como ofuscação.

- CPF dentro de blob de texto é mascarado depois de decodificado; a descrição de prompt também.
- Erro do servidor em `resources/read`, `prompts/get` e nas três listagens vira mensagem genérica, como já acontecia em `tools/call`.
- Contagem de PII de recursos e prompts gravada na auditoria (antes saía sempre zerada).
- Classificador cobre o texto inteiro em janelas, sem o teto de 200 janelas.
- O juiz não deixa o documento fechar a tag `<documento>` do prompt, em qualquer caixa.
- Blob de texto com MIME em maiúsculas ou base64 quebrado em linhas também é lido.
- Base64 escondido depois de muitos blocos inócuos é lido (antes só os 20 primeiros eram decodificados).
- PII que aparece só no conteúdo estruturado ou na descrição do prompt entra na contagem da auditoria.

- Teste final (`dados/teste_final.jsonl`): 60 trechos escritos pelo Gemini sem acesso ao repositório, depois de regras e classificador congelados, medidos uma vez (22 de 36 ataques, 1 de 24 limpos). O 29 de 36 do teste cego fica marcado como otimista, porque versões do classificador foram comparadas nele.

### Outros
- `aprovar --ferramenta NOME` aprova ferramentas específicas sem terminal interativo; o servidor de exemplo ganhou `apagar_documento`, que fica pendente na demonstração.
- `--` dentro dos argumentos do servidor não é mais removido.
- Resumo da auditoria calculado no banco; gravação fora do loop de eventos; migração automática de bancos da 0.1.
- Painel valida a resposta da API linha a linha e mostra os totais de toda a auditoria.
- CI com ruff, cobertura mínima de 80% e linha de base também no teste cego.
- Dependência `mcp>=2.3,<3` declarada corretamente (o código já usava a API 2.x).

## 0.1.0

Primeira versão: proxy MCP com regras PT-BR, máscara de CPF e celular, pinning de ferramentas, auditoria, spans OpenTelemetry, painel e benchmark com teste cego.
