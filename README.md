# Alt

CLI e serviço HTTP para consultar reputação de indicadores e pesquisar registros oficiais de CVE pelo terminal.

## Instalação

Requisitos para a instalação local da CLI: Linux ou macOS, Node.js 22.12+ e npm. A versão usada no projeto está em [.nvmrc](.nvmrc).

Na raiz do repositório:

```sh
npm ci
npm run install:cli
export PATH="$HOME/.local/bin:$PATH"
alt --version
alt lookup --ip 203.0.113.42 --demo
```

Adicione o export de PATH ao perfil do seu shell se necessário. O instalador grava o executável em `~/.local/bin/alt` e imprime o caminho da configuração. Para atualizar, repita a instalação após atualizar o código. Para remover a CLI e preservar a configuração, execute `npm run uninstall:cli`.

## Configuração

A CLI recém-instalada usa `~/.config/alt/.env`. Instalações migradas podem continuar usando o caminho anterior. O servidor e a CLI executada a partir de `dist` usam o `.env` na raiz do projeto. Defina `ALT_ENV_FILE` com um caminho absoluto para selecionar outro arquivo. Variáveis exportadas no ambiente têm precedência.

| Variável | Uso |
| --- | --- |
| `ALT_CLI_ENABLED` | Ativa a CLI. Padrão `true`. |
| `ALT_SERVER_ENABLED` | Ativa o serviço HTTP. Padrão `false`. |
| `ALT_HOST`, `ALT_PORT` | Endereço do serviço. Padrão `127.0.0.1:4318`. |
| `ALT_API_TOKENS` | Tokens do serviço separados por vírgula, com pelo menos 32 caracteres cada. |
| `VIRUSTOTAL_API_KEY` | VirusTotal (`virustotal`). |
| `ABUSEIPDB_API_KEY` | AbuseIPDB (`abuseipdb`). |
| `GREYNOISE_API_KEY` | GreyNoise (`greynoise`). |
| `OTX_API_KEY` | AlienVault OTX (`otx`). |
| `ABUSECH_API_KEY` | ThreatFox (`threatfox`) e URLhaus (`urlhaus`). |

Use [.env.example](.env.example) como modelo. Mantenha chaves e tokens no arquivo privado, com permissão `600`. A CLI lê o arquivo a cada execução. Reinicie o serviço após alterações. O modo `--demo` e as consultas de CVE dispensam chaves de provedores.

## CLI

| Ação | Exemplo |
| --- | --- |
| Ajuda geral ou de um subcomando | `alt --help`, `alt lookup --help`, `alt sources --help`, `alt cve --help` |
| Versão instalada | `alt --version` |
| Fontes configuradas e tipos aceitos | `alt sources` ou `alt sources --json` |
| Consulta de IP | `alt lookup --ip "$IP"` |
| Consulta de domínio com fonte explícita | `alt lookup --domain "$DOMAIN" --source otx` |
| Consulta de hash com múltiplas fontes | `alt lookup --hash "$SHA256" --source virustotal,threatfox` |
| Demonstração sem chamadas externas | `alt lookup --ip 203.0.113.42 --demo` |
| Resumo compacto | `alt lookup --ip 203.0.113.42 --demo --compact` |
| Relatório detalhado | `alt lookup --ip 203.0.113.42 --demo --details` |
| Saída sem cores | `alt lookup --ip 203.0.113.42 --demo --no-color` |
| Saída para scripts | `alt lookup --ip 203.0.113.42 --demo --json` |

`alt lookup` usa todas as fontes configuradas e compatíveis por padrão (`-a` ou `--all-sources`). Use `-s` ou `--source` para limitar os envios. Os atalhos dos tipos são `-i`, `-d` e `-H`. Opções com valor aceitam espaço ou `=`. Use `-h` para ajuda, `-V` para versão e `-j` para JSON. A saída JSON, compacta e detalhada são mutuamente exclusivas.

Consultas reais enviam o indicador às fontes selecionadas. Códigos de saída: `0` para sucesso, `1` para falha parcial ou total de provedores na consulta de reputação e `2` para erro do comando.

### CVEs

Fonte oficial [CVEProject/cvelistV5](https://github.com/CVEProject/cvelistV5).

| Ação | Exemplo |
| --- | --- |
| Consultar um ID | `alt cve CVE-2024-30051` |
| Listar registros da branch principal | `alt cve` |
| Consultar a última release | `alt cve --latest --limit 10` |
| Selecionar uma tag e uma versão de esquema | `alt cve --release cve_2026-12-16_1500Z --schema 5.1.1` |
| Buscar em ID, publicador, título, descrição, fornecedor ou produto | `alt cve --search-by microsoft` |
| Filtrar pelo publicador | `alt cve --assigner microsoft` |
| Filtrar por período relativo | `alt cve --since 24h`, `alt cve --since 2d`, `alt cve --since 1w` |
| Filtrar por datas absolutas | `alt cve --from 2026-12-01 --to 2026-12-15` |
| Combinar filtros com saída JSON | `alt cve -a microsoft --since 2d -n 10 -j` |

No comando `cve`, `-a` equivale a `--assigner`, `-s` a `--search-by` e `-n` a `--limit`. Datas absolutas são inclusivas em UTC. Períodos filtram a data de publicação. O limite padrão é 20 e aceita de 1 a 1000. Consultas por ID baixam um JSON. Listagens leem o arquivo oficial em fluxo e podem consumir bastante banda.

Compatibilidade com scripts existentes: `alt -ip`, `alt -domain`, `alt -hash`, `alt --list-sources` e as formas antigas de filtros CVE, como `--24h` e `--5.1.1`, continuam aceitos.

## Serviço HTTP

Na raiz do projeto, prepare a instalação:

```sh
npm ci
npm run build
(umask 077 && cp -n .env.example .env)
```

Defina `ALT_SERVER_ENABLED=true` e `ALT_API_TOKENS` no `.env`. Use um token aleatório por cliente, gerado com `openssl rand -hex 32`. Inicie com `npm start`. Para acesso remoto, configure TLS e limites de requisições no proxy reverso.

| Rota | Uso |
| --- | --- |
| `GET /health` | Estado do serviço |
| `GET /v1/sources` | Catálogo de fontes com autenticação Bearer |
| `POST /v1/lookup` | Consulta de reputação com autenticação Bearer |

```sh
curl --fail-with-body -H "Authorization: Bearer $ALT_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"type":"ip","value":"203.0.113.42","sources":"all","demo":true}' \
  http://127.0.0.1:4318/v1/lookup
```

O [contrato OpenAPI](openapi.yaml) detalha os parâmetros e as respostas do serviço.

## Verificação

Execute `npm test` para compilar e validar a CLI, os conectores, o servidor e a instalação em um ambiente temporário. Os testes usam dados simulados.
