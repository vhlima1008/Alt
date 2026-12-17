# Alt

Inteligência de vulnerabilidades no terminal. Consulte a reputação de indicadores, priorize CVEs e correlacione o inventário do Wazuh.

```text
Alt · Local
Reputação   CVEs   Fontes
[ IP, domínio ou hash                       ] [ Consultar ]
Fontes consultadas    Respostas obtidas    Com falha
Geolocalização estimada · Sinais de reputação
Comparativo entre fontes
```

A interface interativa abre com `alt tui` e usa a paleta ANSI do terminal. Na aba Reputação, os resultados aparecem em cartões por fonte, em duas colunas nos terminais largos e uma nos estreitos. Os cartões destacam os indicadores de triagem e mostram a origem da resposta. Abra **Detalhes** para ler os dados da API e as evidências da página. Use **Abrir fonte** para acessar o provedor.

## Instalação

| Sistema | Estado |
| --- | --- |
| Linux | Validado em Debian com Python 3.13. Requisito do pacote: Python 3.11+. |
| macOS, Windows e WSL | Suporte multiplataforma em fase beta. Instalação e funcionamento ainda sem validação oficial. |

### Linux

Instale Python e pipx pelo gerenciador de pacotes da distribuição. Com Python 3.11+ ativo, execute na raiz do repositório:

```sh
pipx ensurepath
pipx install .
alt --version
alt lookup --ip 203.0.113.42 --demo
```

Abra outro terminal se o PATH ainda não refletir o `pipx ensurepath`. Para hospedar a API, use `pipx install '.[server]'`. Se a CLI já estiver instalada, use `pipx install --force '.[server]'` para acrescentar o extra. Para atualizar, rode `pipx reinstall alt-intelligence` após atualizar o checkout.

### Interface interativa

Instale o extra `tui` para habilitar a interface no terminal. Se o Alt já
estiver instalado via pipx, use `pipx install --force '.[tui]'`.

```sh
pipx install '.[tui]'
alt tui
```

Informe um indicador e pressione **Enter** para consultar. Use **F1**,
**F2** e **F3** para alternar entre **Reputação**, **CVEs** e **Fontes**.
**Tab** percorre os controles e as setas mudam a seleção da tabela para
consultar os detalhes. **F10** ou **Ctrl+C** fecha a interface.

Na aba **CVEs**, informe um ID ou termo de busca, escolha o período, a
ordenação e, se desejado, restrinja aos registros KEV. As páginas adicionais
estão disponíveis quando a consulta usa o índice SQLite. As buscas executam
em segundo plano. A saída da CLI tradicional continua disponível para scripts.

A TUI usa o Core no modo local. Para usar o servidor configurado no perfil,
execute `alt tui --remote`. Também é possível passar `--server-url`.
O extra da interface pode ser combinado com o do servidor usando
`pipx install '.[server,tui]'`.

## Exemplos de uso

### Reputação de indicadores

Consulta por IP com saída da CLI em modo demonstração.

```text
$ alt lookup --ip 203.0.113.42 --source abuseipdb --demo
ALT / 2026-12-16 19:42 UTC
IP  203.0.113.42
DEMONSTRAÇÃO · DADOS FICTÍCIOS
▲ AbuseIPDB  Confiança de abuso 92%
╭─ AbuseIPDB ─────────────────────────────────╮
│ ▲ Indícios de abuso                         │
│ Confiança de abuso    92%                   │
│ Denúncias em 90 dias  124                   │
│ Usuários distintos    36                    │
│ Última denúncia       15/12/2026, 02:06 UTC │
│ Tipo de uso           Provedor de internet  │
│ Provedor              Exemplo Telecom       │
│ Domínio               example.org           │
╰─────────────────────────────────────────────╯
```

Para consultas reais, configure a fonte e confira o catálogo. A disponibilidade abaixo pertence ao ambiente de exemplo.

```text
$ alt sources
virustotal      ativa     ipv4, ipv6, domain, md5, sha1, sha256
abuseipdb       ativa     ipv4, ipv6
greynoise       sem chave ipv4
otx             sem chave ipv4, ipv6, domain, md5, sha1, sha256
```

`alt lookup --domain "$DOMAIN" --source otx` consulta um domínio. `alt lookup --hash "$SHA256" --source virustotal,threatfox --json` consulta um hash e retorna JSON. Use `--compact` para resumo ou `--details` para interpretação e triagem. Com `--source`, o indicador é enviado somente aos provedores escolhidos.

### Páginas públicas de reputação de IP

```bash
pipx install --force '.[tui,web]'
"$(pipx environment --value PIPX_LOCAL_VENVS)/alt-intelligence/bin/python" -m playwright install chromium --only-shell
ALT_IP_WEB_ENABLED=true alt tui
```

Em um venv, execute o instalador do Chromium com `python -m playwright install chromium --only-shell`.
Adicione `ALT_IP_WEB_ENABLED=true` ao perfil local para ativar de forma persistente.
No modo remoto, instale o extra `web` e o Chromium no servidor e habilite a opção no perfil dele.

A Alt consulta em paralelo as páginas públicas compatíveis com o IP e as APIs
configuradas. Os dados de ambos os canais ficam disponíveis por fonte, mesmo
quando um deles falha. Na aba **Reputação**, o resumo mostra estimativas de
localização atribuídas a cada fonte e sinais como detecções, denúncias e
ocorrências em listas de bloqueio. O comparativo mostra a concordância de
país entre os pares de fontes com dados comparáveis. Os sinais de reputação
são apresentados por provedor. Os resultados da consulta também estão
disponíveis em `alt lookup --ip 8.8.8.8 --json`.

Fontes web: VirusTotal, Shodan, GreyNoise, ThreatFox, Pulsedive, MXToolbox,
IPinfo, RIPEstat e o cliente web RDAP. O AbuseIPDB direciona consultas
automatizadas à API. A coleta usa uma sessão anônima e captura o conteúdo
visível do relatório, até 500 linhas por fonte. Login, verificação de
navegador e limitação de acesso aparecem no resultado da fonte. Uma página
indisponível não indica ausência de risco. A opção envia o IP público
consultado às fontes selecionadas e não aciona o navegador para IPs privados
ou no modo demonstração. [Playwright para Python](https://playwright.dev/python/docs/browsers)

### Enriquecimento de CVEs

Consulta real. O valor EPSS pode mudar conforme novas observações.

```text
$ alt cve CVE-2024-30051 --live --enrich
Alt CVE · refs/heads/main · 1 de 1
Candidatos avaliados: 1 de 1 · Após filtros: 1
CVE-2024-30051 · 2024-05-14 · microsoft · Windows DWM Core Library Elevation of Privilege Vulnerability
  https://github.com/CVEProject/cvelistV5/blob/refs/heads/main/cves/2024/30xxx/CVE-2024-30051.json
  CVSS 7.8 (3.1, CVEProject) · EPSS 6.17% · KEV listado
```

### Priorização no índice SQLite

Captura de um índice local. A cobertura parcial permanece explícita, inclusive quando há CVSS e faltam evidências EPSS ou KEV.

```text
$ alt cve --from 2026-12-16 --to 2026-12-16 --sort cvss --limit 1
Alt CVE · 3228ae7a20fc4446c5c5bee192365702ea3c12ea · 1 de 838
Índice: partial · Após filtros: 838 · Posição: 0
  nvd: 2 atuais, 0 desatualizados, 836 desconhecidos
  first_epss: 2 atuais, 0 desatualizados, 836 desconhecidos
  cisa_kev: 2 atuais, 0 desatualizados, 836 desconhecidos
CVE-2026-131524 · 2026-12-16 · cisco · Cisco Secure Firewall Adaptive Security Appliance Software and Secure Firewall Threat Defense Software VPN Web Server Remote Code Execution Vulnerability
  https://github.com/CVEProject/cvelistV5/blob/3228ae7a20fc4446c5c5bee192365702ea3c12ea/cves/2026/131xxx/CVE-2026-131524.json
  CVSS 10.0 (3.1, CVEProject) · EPSS indisponível · KEV indisponível
```

### Inventário e correlação Wazuh

Saídas da CLI com dados simulados.

```text
$ alt wazuh agents
001  lab-linux  active
```

Trecho do inventário de pacotes em JSON, com dados simulados.

```text
$ alt wazuh agent 001 --inventory
{
  "agent": {
    "id": "001",
    "name": "lab-linux",
    "status": "active"
  },
  "manager_version": "4.14.0",
  "packages": [
    {
      "name": "example",
      "version": "1.2.3",
      "vendor": "Example Inc.",
      "type": "npm",
      "architecture": "all"
    }
  ],
  "status": "complete"
}
```

A avaliação correlaciona o inventário com o índice CVE opcional e inclui as detecções reportadas pelo Wazuh.

```text
$ alt wazuh scan --agent 001 --limit 3
Wazuh · agente 001 · partial · 3 de 3
WAZUH_DETECTED         CVE-2099-1001  example 1.2.3  CVSS 8.8
ALT_DETECTED           CVE-2099-1002  example 1.2.3  CVSS 9.8
POTENTIALLY_AFFECTED   CVE-2099-1003  example 1.2.3+deb12u1  CVSS —
```

`WAZUH_DETECTED` identifica uma detecção do Wazuh. `ALT_DETECTED` exige evidência explícita de fabricante, produto, ecossistema e versão afetada. `POTENTIALLY_AFFECTED` indica revisão, inclusive quando backports ou restrições de plataforma podem alterar a aplicabilidade. `NOT_AFFECTED` indica uma versão explicitamente excluída e `INSUFFICIENT_DATA` sinaliza dados insuficientes. O silêncio do Wazuh é inconclusivo.

### CLI remota e API

A CLI remota usa o mesmo formato de saída e consulta o índice do servidor. Configure `ALT_SERVER_URL` e `ALT_API_KEY`, então use `alt --remote cve CVE-2024-30051` ou `alt --remote wazuh scan --agent 001 --json`.

Exemplo de verificação HTTP com o serviço em execução:

```text
$ curl -fsS http://127.0.0.1:4318/health
{"status": "ok"}
```

## Configurações

Crie o arquivo privado usando o [modelo de configuração](.env.example):

```sh
alt_config="${XDG_CONFIG_HOME:-$HOME/.config}/alt"
install -d -m 700 "$alt_config"
(umask 077 && set -C && cat .env.example > "$alt_config/.env")
```

O comando preserva a configuração existente. `ALT_ENV_FILE` seleciona outro arquivo. `ALT_CLI_ENV_FILE` e `ALT_SERVER_ENV_FILE` selecionam perfis dedicados e têm prioridade sobre `ALT_ENV_FILE`. Variáveis exportadas prevalecem sobre o arquivo. Em instalações editáveis, um `.env` na raiz também é aceito.

| Área | Variáveis |
| --- | --- |
| CLI | `ALT_CLI_ENABLED`, `ALT_MODE` (`local` por padrão), `ALT_SERVER_URL`, `ALT_API_KEY` |
| Server | `ALT_SERVER_ENABLED`, `ALT_HOST`, `ALT_PORT`, `ALT_API_TOKENS` |
| Reputação | `VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY`, `GREYNOISE_API_KEY`, `OTX_API_KEY`, `ABUSECH_API_KEY` (ThreatFox e URLhaus) |
| CVEs | `NVD_API_KEY` opcional para a cota autenticada e `ALT_CVE_INDEX` para o índice SQLite |
| Wazuh Manager | `ALT_WAZUH_MANAGER_URL`, `ALT_WAZUH_MANAGER_USER`, `ALT_WAZUH_MANAGER_PASSWORD`, `ALT_WAZUH_MANAGER_CA` |
| Wazuh Indexer | `ALT_WAZUH_INDEXER_URL`, `ALT_WAZUH_INDEXER_USER`, `ALT_WAZUH_INDEXER_PASSWORD`, `ALT_WAZUH_INDEXER_CA`, `ALT_WAZUH_CLUSTER` |

### Ativar e manter o índice CVE

```sh
install -d -m 700 "$HOME/.local/share/alt"
export ALT_CVE_INDEX="$HOME/.local/share/alt/cves.sqlite"
alt --local cve-sync
alt --local cve-sync --enrich-only --from 2026-12-01 --batch-size 5
```

A carga inicial baixa o catálogo completo e pode exigir alguns gigabytes. As próximas sincronizações usam deltas. Se o checkpoint sair da janela oficial, use `alt --local cve-sync --rebuild`. As consultas ao SQLite filtram e ordenam todo o período indexado antes de aplicar `--limit` e `--offset`. CLI e Server no mesmo host podem apontar para o mesmo arquivo.

Sem o índice, ou com `--live`, listagens enriquecidas avaliam os cinco registros mais recentes por padrão. Ajuste `--candidate-limit` de 1 a 20 e confira `candidates_truncated`. Use `--latest` ou `--release` para snapshots históricos. Datas absolutas são inclusivas em UTC. `--no-kev` no índice exige ausência confirmada em catálogo válido.

### Conectar o Wazuh

Configure os endereços HTTPS do Manager (porta padrão `55000`) e do Indexer (`9200`). Use contas de leitura dedicadas. O Manager precisa listar agentes. O Indexer precisa ler pacotes, sistema, hotfixes e estados de vulnerabilidade. Use as opções `_CA` para CAs privadas e `ALT_WAZUH_CLUSTER` para limitar o escopo em um Indexer compartilhado.

O fluxo é síncrono e somente leitura. A correlação local usa os registros CNA e as evidências presentes no índice, mantendo o inventário no ambiente. A integração foi exercitada com dados simulados e ainda requer validação nas versões Wazuh 4.x e 5.x do ambiente de destino.

### Hospedar o serviço HTTP

Com o extra `server` instalado, defina `ALT_SERVER_ENABLED=true` e preencha `ALT_API_TOKENS` com tokens distintos por cliente, separados por vírgula e com pelo menos 32 caracteres. Gere cada token com `openssl rand -hex 32`. Inicie com `alt-server`.

Por padrão, o serviço escuta em `127.0.0.1:4318`. Use HTTPS para acesso remoto. As rotas operacionais exigem autenticação Bearer. Configure as chaves dos provedores no Server e entregue somente um token do Alt a cada consumidor.

## Documentação adicional

- CLI, flags e atalhos: `alt --help`, `alt lookup --help`, `alt cve --help`, `alt cve-sync --help`, `alt tui --help` e `alt wazuh --help`.
- Endpoints, parâmetros e respostas: [contrato OpenAPI](openapi.yaml).
- Ambiente isolado de desenvolvimento: [Python venv](https://docs.python.org/3/library/venv.html).
- Interfaces oficiais do Wazuh: [Manager API](https://documentation.wazuh.com/current/user-manual/api/reference.html) e [Indexer API](https://documentation.wazuh.com/current/user-manual/indexer-api/reference.html).
- Fontes de CVE: [CVEProject](https://github.com/CVEProject/cvelistV5), [NVD](https://nvd.nist.gov/developers/vulnerabilities), [FIRST EPSS](https://www.first.org/epss/data.html) e [CISA KEV](https://github.com/CISAGov/kev-data).

Para verificar o código local em um ambiente Python isolado, instale com `python -m pip install -e '.[server,tui]'` e execute `python -m unittest discover -s tests -v`. Em Debian, a criação do ambiente pode exigir o pacote `python3-venv`.
