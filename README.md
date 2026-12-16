# Alt

Serviço e CLI para consultar reputação de indicadores. O projeto roda com Node.js 22, TypeScript e NestJS. Não depende do AFFiNE. A integração futura do AFFiNE será cliente HTTP.

| Módulo | Responsabilidade |
| --- | --- |
| [Core](src/core/index.ts) | Valida o indicador, seleciona fontes, executa consultas e isola erros. Os [relatórios](src/core/reports.ts) contêm alertas, resumo e campos estruturados. |
| [Server](src/server/index.ts) | Expõe o core via HTTP com autenticação por token. |
| [CLI](src/cli/index.ts) | Chama o core no próprio processo. Não abre porta e não requer servidor. |

## Instalação da CLI

Use Linux ou macOS, terminal UTF-8, npm e Node.js 22.12 ou superior. O projeto foi testado no Linux com a versão indicada em [.nvmrc](.nvmrc). Se usar nvm, execute `nvm install` e `nvm use` na raiz do Alt. O instalador funciona por usuário e dispensa sudo.

### 1. Instalar e validar

Execute os comandos na pasta que contém `package-lock.json`.

```sh
node --version
npm ci
npm test
npm run install:cli
export PATH="$HOME/.local/bin:$PATH"
command -v alt
alt --version
alt -ip 203.0.113.42 --source virustotal,abuseipdb --demo
```

Se necessário, adicione a linha de PATH ao perfil do shell. O [instalador](scripts/install-cli.mjs) compila o projeto, reúne a CLI e o core em um executável JavaScript e testa a demonstração antes da troca. Nenhum servidor é iniciado. O executável requer o Node usado durante a instalação.

| Arquivo | Função |
| --- | --- |
| `~/.local/bin/alt` | Comando do usuário, modo 700 |
| `~/.config/alt/.env` | Configuração de uma instalação nova, modo 600 |
| `<raiz do Alt>/.env` | Configuração do servidor, do modo de desenvolvimento e das instalações migradas do primeiro lançador local |

O instalador informa o caminho efetivo da configuração. O executável contém o caminho do arquivo, sem incorporar seus valores. Um comando de outro projeto no destino interrompe a instalação. Use `type -a alt` para diagnosticar conflitos no PATH.

### 2. Habilitar provedores

Edite o arquivo informado pelo instalador. Preencha apenas as variáveis das fontes autorizadas, listadas em [Fontes e credenciais](#fontes-e-credenciais). Mantenha as credenciais fora de scripts, histórico do terminal e controle de versão.

```sh
alt --list-sources
# Usar outro perfil somente nesta execução
ALT_ENV_FILE="$HOME/.config/alt/.env" alt --list-sources
```

O arquivo é lido a cada chamada da CLI. O processo do servidor requer reinicialização. As variáveis já exportadas pelo shell prevalecem sobre o arquivo. O caminho absoluto de `ALT_ENV_FILE` substitui a localização padrão. O diretório atual não altera o perfil escolhido.

### 3. Atualizar ou remover

Após obter a revisão desejada do código, repita `npm ci`, `npm test` e `npm run install:cli`. A instalação preserva a configuração. Faça o mesmo após mudar de versão ou caminho do Node. Para reverter, reinstale a revisão anterior com o respectivo lockfile.

```sh
npm run uninstall:cli
```

A remoção mantém os arquivos de configuração e o servidor independente. Ao desativar definitivamente um ambiente, revogue as credenciais associadas.

### Desenvolvimento sem instalação

```sh
npm ci
npm run build
(umask 077 && cp -n .env.example .env)
node dist/cli/index.js --help
```

O comando instalado é uma cópia independente. Durante o desenvolvimento, use `npm run build` e `npm run cli -- --help` para testar o código local.

## Terminal

A visão padrão mostra o indicador, o horário UTC, um resumo e um quadro por fonte. Abaixo está uma execução local com dados fictícios. O horário varia por execução.

```text
  ▄▀█  █    ▀█▀   ALT  /  2026-12-16 15:18 UTC
  █▀█  █▄▄   █    IP  203.0.113.42
DEMONSTRAÇÃO · DADOS FICTÍCIOS

! VirusTotal  12 maliciosos · 3 suspeitos   ▲ AbuseIPDB  abuso 92%

╭─ VirusTotal ──────────────────────────────────────╮
│ !  Classificação maliciosa em pelo menos um motor │
│ Última análise   15/12/2025, 12:00 UTC            │
│ Malicioso        12                               │
│ Suspeito         3                                │
│ Inofensivo       61                               │
│ Sem veredito     16                               │
│ Tempo esgotado   2                                │
╰───────────────────────────────────────────────────╯

╭─ AbuseIPDB ──────────────────────────────────╮
│ ▲  Indícios de abuso                         │
│ Confiança de abuso     92%                   │
│ Denúncias em 90 dias   124                   │
│ Usuários distintos     36                    │
│ Última denúncia        15/12/2026, 02:06 UTC │
│ Tipo de uso            Provedor de internet  │
│ Provedor               Exemplo Telecom       │
│ Domínio                example.org           │
╰──────────────────────────────────────────────╯
```

| Opção | Uso |
| --- | --- |
| Sem opção de formato | Resumo e quadros com campos alinhados |
| `--compact` | Indicador e principais métricas de cada fonte |
| `--details` | Quadros, interpretação e tarefa sugerida quando aplicável |
| `--json` | Contrato estruturado para automação, sem desenho ou cores |
| `--no-color` | Desativa sequências ANSI para a consulta atual |

Escolha apenas um entre `--compact`, `--details` e `--json`. Redirecionar a saída desativa as cores automaticamente. Use `NO_COLOR=1` para toda a sessão. As linhas se ajustam à largura disponível, entre 16 e 84 colunas.

| Símbolo | Significado na triagem |
| --- | --- |
| ! vermelho | Pelo menos uma classificação maliciosa explícita |
| ▲ amarelo | Indício ou associação que merece revisão |
| i ciano | Contexto, por exemplo menções em publicações |
| ✓ verde | Classificação benigna explícita |
| ? cinza | Evidência inconclusiva |
| × vermelho | Falha técnica, sem veredito dessa fonte |

As cores representam a interpretação do Alt. A confiança de abuso do AbuseIPDB e o número de motores do VirusTotal usam escalas diferentes. Uma indicação benigna isolada não garante segurança.

### Exemplos

```sh
alt --help
alt -ip 203.0.113.42 --all-sources --demo --compact
alt -ip 203.0.113.42 --source virustotal --demo --details
alt --list-sources
alt -ip 203.0.113.42 --all-sources --demo
alt -ip 203.0.113.42 --source virustotal,abuseipdb --demo --json
```

A demonstração usa somente o IP de documentação acima e respostas fictícias locais. Sem `--demo`, a consulta envia o indicador às fontes escolhidas. Só envie dados que possam ser compartilhados com esses serviços. Mesmo no modo CLI, consultas reais precisam de internet e chaves. Exemplos com variáveis preenchidas pelo operador:

```sh
alt -ip "$IP" --all-sources
alt -domain "$DOMAIN" --source otx
alt -hash "$SHA256" --source virustotal,threatfox --json
```

Escolha exatamente um tipo e um seletor. `--all-sources` usa todas as fontes compatíveis com chave presente. Com `--source`, uma lista incompatível ou sem credenciais falha antes dos envios. Uma chave presente não garante autorização do fornecedor. O modo JSON escreve o resultado em stdout e erros de entrada em stderr. Código de saída 0 para sucesso, 1 para falha parcial ou total de provedores, 2 para uso ou configuração inválida. Use `NO_COLOR=1` para remover as cores.

## Fontes e credenciais

| ID da fonte | Variável | Tipos aceitos |
| --- | --- | --- |
| [virustotal](https://docs.virustotal.com/reference/ip-object) | VIRUSTOTAL_API_KEY | IP, domínio e hash |
| [abuseipdb](https://docs.abuseipdb.com/) | ABUSEIPDB_API_KEY | IPv4 e IPv6 |
| [greynoise](https://docs.greynoise.io/reference/getcommunityip) | GREYNOISE_API_KEY | IPv4 |
| [otx](https://github.com/AlienVault-OTX/OTX-Python-SDK) | OTX_API_KEY | IP, domínio e hash |
| [threatfox](https://threatfox.abuse.ch/api/) | ABUSECH_API_KEY | IP, domínio e hash |
| [urlhaus](https://urlhaus.abuse.ch/api/) | ABUSECH_API_KEY | IP, domínio, MD5 e SHA256 |

Hash inclui MD5, SHA1 e SHA256, salvo indicação na tabela. Para domínios, use somente o nome DNS em ASCII. A URL completa não é aceita. Os testes usam respostas simuladas. A documentação detalhada do URLhaus exige login.

## Operação independente

| ALT_CLI_ENABLED | ALT_SERVER_ENABLED | Efeito |
| --- | --- | --- |
| true | false | Apenas terminal, padrão do exemplo |
| false | true | Apenas serviço |
| true | true | Ambos |
| false | false | Entradas desativadas |

As opções controlam os pontos de entrada. Em uma infraestrutura compartilhada, rode o processo do servidor com uma conta própria e mantenha o arquivo de credenciais privado. Para separar permissões e chaves entre modos, use arquivos distintos via ALT_ENV_FILE.

## Serviço HTTP

Na raiz do projeto, siga a preparação de [desenvolvimento sem instalação](#desenvolvimento-sem-instalação). O serviço depende do conteúdo de `dist/server` e das dependências npm. O instalador da CLI não distribui o servidor.

Habilite ALT_SERVER_ENABLED no .env. Configure ALT_API_TOKENS com um segredo aleatório por cliente, separado por vírgulas. Cada token deve conter pelo menos 32 caracteres sem espaços. Gere os tokens localmente, por exemplo com `openssl rand -hex 32`. Distribua apenas o token de cada aplicação. Todos têm acesso às mesmas fontes. Remova o token e reinicie o serviço para revogar o acesso.

```sh
npm start
```

O endereço padrão é http://127.0.0.1:4318. Para outras máquinas, publique o serviço atrás de um proxy com TLS e limites de requisições. ALT_HOST e ALT_PORT controlam a interface e a porta. O processo roda em primeiro plano. Configure o supervisor do servidor para executar `node dist/server/index.js` se precisar de inicialização automática. Use clientes de servidor para manter tokens fora do navegador.

[Contrato OpenAPI](openapi.yaml). GET /health é público. GET /v1/sources e POST /v1/lookup exigem autenticação. Exemplo com ALT_TOKEN definido no ambiente do cliente:

```sh
curl -sS http://127.0.0.1:4318/health
curl -sS -H "Authorization: Bearer $ALT_TOKEN" http://127.0.0.1:4318/v1/sources
curl -sS -H "Authorization: Bearer $ALT_TOKEN" -H 'Content-Type: application/json' \
  -d '{"type":"ip","value":"203.0.113.42","sources":["virustotal","otx"],"demo":true}' \
  http://127.0.0.1:4318/v1/lookup
```

Para todas as fontes, use `"sources":"all"`. Cada resposta inclui o indicador, a data UTC, o sinalizador demo e results. Verifique ok individualmente. Um sucesso parcial retorna HTTP 200. Se todos os provedores falharem, o servidor retorna 502 com os resultados. Entradas inválidas retornam 400 e falhas de autenticação retornam 401. Uma falha não equivale a uma consulta sem correspondências. A aplicação não mantém histórico de consultas.

## Diagnóstico e suporte

| Sintoma | Verificação |
| --- | --- |
| `alt: command not found` | Verifique `~/.local/bin` no PATH e abra outro terminal |
| Interpretador ausente | Reinstale a CLI com a versão ativa do Node |
| Nenhuma fonte configurada | Confira o arquivo indicado pelo instalador e execute `alt --list-sources` |
| HTTP 401 ou 403 do provedor | Confira a credencial e as permissões do plano |
| HTTP 404 | A fonte não encontrou o recurso solicitado |
| HTTP 429 | Aguarde a renovação da cota do provedor |
| Falha parcial | Consulte `results[].ok` e preserve os resultados bem-sucedidos |

Para reproduzir problemas, use `--demo` antes de consultas externas. Informe a versão do Alt, sistema operacional, comando com indicador fictício e resultado esperado. Remova chaves, cabeçalhos de autenticação e indicadores privados de qualquer relatório de erro.

## Extensão

Adicione a fonte ao registro em [engines.ts](src/core/engines.ts), com identificador único, tipos aceitos, variável de credencial, consulta e exemplo local. O formato Report independe da interface. O alerta usa cor, texto e tarefa opcional. Adicione testes em test/ com respostas simuladas. Novas famílias de conteúdo, como CVEs, exigirão validador e contrato próprios. Não há suporte a CVEs nesta versão.


### Verificação das mudanças

Execute `npm test` para compilar e testar a CLI, o servidor, os provedores simulados e o ciclo de instalação em uma pasta temporária. O [renderizador](src/cli/render.ts) trata largura, quebras e cores. A [interpretação de evidências](src/core/reports.ts) permanece no core. Ao introduzir um provedor, revise também o resumo compacto e teste os modos colorido, sem cor e JSON. Os testes de demonstração não consomem cota.
