# Alt

CLI e serviço HTTP para consultar reputação de indicadores e pesquisar registros oficiais de CVE pelo terminal.

## Instalação no Linux

Requisitos: Python 3.11+ e pipx. Em Debian e Ubuntu, instale `pipx` com o gerenciador de pacotes da distribuição. Na raiz do repositório:

```sh
pipx ensurepath
pipx install .
alt --version
alt lookup --ip 203.0.113.42 --demo
```

Abra um novo terminal após `pipx ensurepath` se necessário. Para atualizar uma instalação do checkout atual, use `pipx reinstall alt-intelligence`. Para remover os executáveis, use `pipx uninstall alt-intelligence`. A configuração fica fora do pacote.

Para uma instalação de desenvolvimento, use `python3 -m venv .venv` e `.venv/bin/python -m pip install -e .`. Em distribuições Debian, a criação do ambiente pode exigir `python3-venv`. Com uv, use `uv venv .venv` e `uv pip install -e .`.

## Instalação do Server

A instalação padrão da CLI dispensa o servidor WSGI. Para hospedar a API, instale o extra `server`:

```sh
pipx install '.[server]'
```

Se a CLI já foi instalada com pipx, use `pipx install --force '.[server]'` para incluir o extra. Em ambiente virtual, use `python -m pip install -e '.[server]'`.

## Configuração

A CLI e o serviço usam `${XDG_CONFIG_HOME:-$HOME/.config}/alt/.env` por padrão. Para criar o arquivo a partir deste checkout:

```sh
alt_config="${XDG_CONFIG_HOME:-$HOME/.config}/alt"
install -d -m 700 "$alt_config"
(umask 077 && set -C && cat .env.example > "$alt_config/.env")
```

O comando preserva um arquivo existente. Use `ALT_ENV_FILE=/caminho/absoluto/.env` para apontar para a configuração anterior. Um checkout instalado em modo editável também aceita o `.env` na raiz. Variáveis exportadas no ambiente têm precedência. Use `ALT_CLI_ENV_FILE` e `ALT_SERVER_ENV_FILE` para selecionar arquivos dedicados, com prioridade sobre `ALT_ENV_FILE`.

| Variável | Uso |
| --- | --- |
| `ALT_CLI_ENABLED` | Ativa a CLI. Padrão `true`. |
| `ALT_SERVER_ENABLED` | Ativa o serviço HTTP. Padrão `false`. |
| `ALT_HOST`, `ALT_PORT` | Endereço do serviço. Padrão `127.0.0.1:4318`. |
| `ALT_API_TOKENS` | Tokens do serviço separados por vírgula, com pelo menos 32 caracteres cada. |
| `ALT_MODE` | Modo padrão da CLI. Use `local` ou `remote`. Padrão `local`. |
| `ALT_SERVER_URL` | URL da instância no modo remoto. |
| `ALT_API_KEY` | Token do Alt usado pela CLI remota. Deve corresponder a um token de `ALT_API_TOKENS` no servidor. |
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

### Modo remoto

Use `--remote` para consultar a instância definida em `ALT_SERVER_URL`, ou informe `--server-url` diretamente. Grave `ALT_API_KEY` no perfil privado da CLI. As credenciais dos provedores permanecem no Server. HTTPS é obrigatório fora do loopback.

```sh
alt --remote sources --json
alt lookup --server-url https://alt.example.org --ip 203.0.113.42 --demo
alt --remote cve CVE-2024-30051 --enrich --json
alt --local sources
```

Catálogo, reputação e CVEs usam o mesmo contrato e o mesmo Core nos dois modos. `--local` substitui um padrão remoto para a execução atual.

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

### Enriquecimento de CVEs

```sh
alt cve CVE-2024-30051 --enrich --json
alt cve --since 2d --candidate-limit 5 --min-epss 0.1 --sort epss
alt cve --since 1w --kev --severity critical --sort cvss
```

`--min-cvss` aceita 0 a 10, `--min-epss` aceita 0 a 1, e `--kev` e `--no-kev` filtram o catálogo CISA. `--sort` aceita `date`, `cvss`, `epss`, `kev` e `severity`. Use `--order asc` para inverter a ordem. Filtros de evidência ativam o enriquecimento. Em listagens, ele avalia os cinco candidatos publicados mais recentes por padrão. `--candidate-limit` aceita 1 a 20. A saída informa o total original, quantos foram avaliados e se houve truncamento.

O JSON preserva o registro oficial integral em `original` e entrega evidências com fonte e datas em `enrichment`. CVSS, EPSS e KEV são exibidos separadamente. Use `NVD_API_KEY` para utilizar a cota autenticada do NVD. Ausência de entrada KEV e falha no catálogo são estados distintos.

### Índice CVE opcional

Defina `ALT_CVE_INDEX` com o caminho absoluto de um arquivo SQLite fora do repositório. Use o mesmo caminho no perfil da CLI e do Server quando ambos acessarem o mesmo índice no host. Mantenha o arquivo em armazenamento local com permissão para o usuário do serviço. O Alt usa SQLite em modo WAL.

```sh
install -d -m 700 "$HOME/.local/share/alt"
export ALT_CVE_INDEX="$HOME/.local/share/alt/cves.sqlite"
alt --local cve-sync
alt --local cve-sync --enrich-only --from 2026-12-01 --batch-size 5
alt cve --from 2026-12-01 --sort cvss --limit 20 --offset 0 --json
```

A primeira sincronização lê o catálogo completo e pode exigir alguns gigabytes de disco durante a gravação. Repita `alt --local cve-sync` para aplicar os deltas do CVEProject. Se o log oficial já não cobrir o checkpoint, use `alt --local cve-sync --rebuild` para recuperar o catálogo. `--enrich-only` executa um lote retomável de evidências que precisam de atualização. Agende esses comandos no host do índice conforme a janela operacional. As consultas ao índice não executam chamadas externas.

O limite e o deslocamento são aplicados depois de filtrar e ordenar todos os registros indexados do período. `index.sources` informa a cobertura atual, desatualizada e desconhecida por fonte. Falhas de atualização mantêm a evidência anterior e registram sua idade. `--no-kev` exige ausência confirmada em um catálogo ainda válido.

Sem `ALT_CVE_INDEX`, o Alt mantém as consultas sob demanda. `--live` força uma consulta direta e `--release` consulta o snapshot histórico fora do índice. A API aceita `live` e `offset` na pesquisa CVE. A API remota consulta o índice do servidor, quando configurado. A sincronização é um comando administrativo local.

## Serviço HTTP

Com o extra `server` instalado, defina `ALT_SERVER_ENABLED=true` e `ALT_API_TOKENS` na configuração. Use um token aleatório por cliente, gerado com `openssl rand -hex 32`.

```sh
alt-server
```

O processo roda em primeiro plano e escuta no loopback por padrão. Para operação contínua no Linux, configure o supervisor com o caminho absoluto de `alt-server` e, se necessário, `ALT_ENV_FILE`. Para acesso remoto, configure TLS e limites de requisições no proxy reverso.

| Rota | Uso |
| --- | --- |
| `GET /health` | Estado do serviço |
| `GET /v1/sources` | Catálogo de fontes com autenticação Bearer |
| `POST /v1/lookup` | Consulta de reputação com autenticação Bearer |
| `POST /v1/cves/search` | Pesquisa e enriquecimento de CVEs com autenticação Bearer |

```sh
curl --fail-with-body -H "Authorization: Bearer $ALT_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"type":"ip","value":"203.0.113.42","sources":"all","demo":true}' \
  http://127.0.0.1:4318/v1/lookup
```

O [contrato OpenAPI](openapi.yaml) detalha os parâmetros e as respostas do serviço.

## Wazuh

Configure `ALT_WAZUH_MANAGER_URL` e `ALT_WAZUH_INDEXER_URL` com HTTPS e as portas
do ambiente (por padrão, 55000 e 9200). Use os pares `_USER` e `_PASSWORD`
correspondentes em um perfil privado. Para certificados assinados por CA
interna, configure `_CA` com o arquivo PEM. Defina `ALT_WAZUH_CLUSTER` se
mais de um cluster compartilhar o Indexer.

```sh
alt wazuh agents
alt wazuh agent 001 --inventory
alt wazuh scan --agent 001 --limit 20
alt --remote wazuh scan --agent 001 --json
```

A conta do Manager precisa de acesso de leitura a agentes. A conta do Indexer
precisa de leitura de pacotes, sistema, hotfixes e vulnerabilidades. A avaliação
é síncrona e não grava no Wazuh. Com `ALT_CVE_INDEX` configurado, o Alt cruza o
inventário com os registros CNA locais e anexa as evidências já enriquecidas.
Nomes de pacotes internos ficam no ambiente durante a avaliação.

Uma correspondência simples de nome, versões com backports ou regras de
aplicabilidade que exigem contexto adicional são triadas para revisão. O Alt
só emite `ALT_DETECTED` quando fabricante, produto, ecossistema e versão literal
afetada são coerentes. A classificação `WAZUH_DETECTED` indica uma detecção
reportada pelo Wazuh. Uma ausência de detecção no Wazuh não estabelece o estado
da vulnerabilidade. A resposta indica fontes indisponíveis ou coletas truncadas.
O estado da coleta descreve a cobertura das fontes consultadas. Regras de
comparação específicas de distribuições e correções Windows ainda exigem revisão.

## Verificação

Com o pacote instalado no ambiente de desenvolvimento:

```sh
python -m unittest discover -s tests -v
```

Os testes cobrem CLI e aliases, conectores simulados, autenticação HTTP, paridade local/remota e leitura de arquivos CVE em fluxo.
