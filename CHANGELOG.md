# Changelog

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
