# Wirepeek

Monitor local de conexões TCP/UDP e processos. Não encerra, bloqueia nem altera conexões ou processos.

## Recursos

- Atualização da tabela a cada 2 segundos, com programa, PID, protocolo, endereços, estado e detalhes do processo.
- Regras para portas, serviços expostos, caminhos, nomes de componentes do Windows e cadeia de processos.
- Linha de base local e detecção de beaconing por histórico SQLite.
- Domínios externos obtidos do cache DNS do Windows, sem consulta à internet.
- Busca, filtros, histórico de 30 dias, lista de confiança e ocultação de conexões locais.
- Filtro de exibição estilo Wireshark, com campos, operadores e CIDR para IP.
- Agrupamento das conexões por programa, com expansão para ver os detalhes de cada conexão.
- Clique em um grupo para abrir ou fechar; role ou arraste o rodapé para ver mais teclas. Todas as teclas também funcionam por clique.
- Ordem fixa do rodapé: Buscar | Filtro | Agrupar | Pausar | IA Analysis | Trust | Base | Wireshark | Locais | Hist | PT/BR | Log | Atual. | Sair.
- Relatórios HTML e JSON com resumo e conexões atuais.
- Análise opcional por Ollama local, iniciada pelo usuário.

## Estrutura do projeto

```text
wirepeek/
├── README.md
├── .gitignore
├── cadeias.py
├── idiomas.py
├── logs.py
├── requirements.txt
├── wirepeek.py
├── config/
│   ├── instrucoes_ia.pt.txt
│   └── instrucoes_ia.en.txt
├── dados/
│   └── wirepeek.db
├── logs/
│   └── wirepeek.log
└── relatorios/
    ├── *.html
    └── *.json
```

Os arquivos em `dados\`, `logs\` e `relatorios\` são gerados durante o uso do programa.

## Requisitos e instalação

1. Instale o Python 3.9 ou superior e habilite a inclusão no `PATH`.
2. Extraia o projeto e abra um terminal na pasta que contém `wirepeek.py`.
3. Crie o ambiente virtual, ative-o e instale as dependências:

   ```text
   python -m venv .venv
   .venv\Scripts\activate
   pip install -r requirements.txt
   ```

4. Para habilitar a análise por IA, instale e inicie o Ollama e baixe o modelo padrão:

   ```text
   ollama pull llama3.2
   ```

5. Inicie o Wirepeek em um terminal elevado para maximizar a leitura de detalhes:

   ```text
   python wirepeek.py
   ```

## Uso

### Tela principal

| Tecla | Ação |
|---|---|
| `/` | Buscar por programa, PID, porta, IP, domínio, caminho ou cadeia. |
| `f` | Alternar filtros: todas, externas, escutando, atenção, novas, confiáveis, cadeias, fora do padrão e beaconing. |
| `g` | Alternar entre conexões agrupadas por programa e lista completa. |
| `h` | Abrir Hist; `t` alterna o período e `/` busca. |
| `a` / `A` | Análise contextual com Ollama local: conexão/grupo selecionado ou, sem seleção, visão geral. |
| `e` | Gerar o Log (relatório HTML e JSON) em `relatorios\`. |
| `c` | Marcar ou desmarcar o programa como confiável. |
| `w` | Copiar o filtro Wireshark da conexão selecionada. |
| `l` | Ocultar ou mostrar conexões locais sem alerta na tabela. |
| `b` | Consultar o estado da linha de base; nela, `r` inicia a reinicialização. |
| `p` | Pausar ou retomar a atualização automática. |
| `r` | Atualizar conexões; no estado da linha de base, iniciar reinicialização. |
| `i` | Alternar o idioma da interface entre inglês (EN) e português do Brasil (PT/BR). |
| `Esc` / `q` | Limpar busca ou fechar a tela / sair. |

Na tela de confirmação da linha de base, `s` confirma e `n` cancela. `Esc` fecha telas secundárias.

O idioma inicial respeita `WIREPEEK_IDIOMA` (`pt` ou `en`) e depois a
preferência salva em `dados\preferencias.json`; sem configuração ou preferência,
o padrão é inglês (EN).

### Filtro de exibição

Na busca (`/`), texto sem operadores continua sendo busca por palavras. Expressões aceitam valores entre aspas; campos e texto não diferenciam maiúsculas de minúsculas. `ip` e `porta` verificam os lados local e remoto; `ip ==` também aceita CIDR.

| Campo | Descrição |
|---|---|
| `programa` / `program`, `pid`, `proto` | Programa, PID e protocolo. |
| `ip`, `local`, `remoto` / `remote` | Endereço IP ou endereço local/remoto. |
| `porta` / `port`, `porta_local`, `porta_remota` | Portas local e remota. |
| `estado` / `state`, `destino` / `dest`, `escutando` / `listening` | Estado, tipo de destino e escuta. |
| `dominio` / `domain`, `caminho` / `path`, `usuario` / `user` | Domínio, caminho e usuário. |
| `servico` / `service`, `nivel` / `level`, `confiavel` / `trusted`, `nova` / `new` | Serviço, nível (0–2) e indicadores. |

Operadores: `==`, `!=` (com curingas `*` e `?`), `~` (contém), `>`, `<`, `>=`, `<=`, `in (a, b)`, `and`, `or`, `not`, `&&`, `||`, `!` e parênteses. Expressões têm limite de 300 caracteres e profundidade 20.

```text
programa == chrome* and porta == 443
destino == externo and nivel >= 1
ip == 10.0.0.0/8 and not confiavel
porta in (3389, 445)
```

## Detecções e limites

- **Nível 2:** regra de maior gravidade. **Nível 1:** atenção. Nenhum nível confirma atividade maliciosa.
- **Linha de base:** torna-se ativa após 3 dias corridos e pelo menos 12 horas de uso. Aprende padrões agregados locais; pode aprender um comportamento já comprometido.
- **Beaconing:** analisa eventos `nova` das últimas 6 horas. Requer 8 ocorrências, intervalos de 20 segundos a 2 horas e pelo menos 80% dos intervalos dentro de ±25% da mediana. Executa na abertura e depois a cada 60 segundos. Aplicativos legítimos periódicos também podem gerar avisos.
- **Domínios:** dependem de entradas recentes no cache DNS local. DNS sobre HTTPS pode não aparecer; um IP de CDN pode atender vários domínios.
- A escuta SMB padrão do System (PID 4) na porta 445 é apresentada como informação, não como alerta.
- Conexões muito curtas podem não ser observadas. Endereço externo não representa reputação.
- A ocultação local afeta apenas a tabela; não altera dados usados por logs, histórico, relatórios ou análise por IA.

## Análise por IA

Usa o Ollama em `127.0.0.1` somente quando solicitada. As teclas `a` e `A` acionam a mesma análise contextual: conexão ou grupo selecionado; sem seleção, visão geral. Em CPU, a geração pode demorar: ajuste `WIREPEEK_IA_CTX` (padrão 6144), `WIREPEEK_IA_MAX` (padrão 20 conexões) e `WIREPEEK_IA_TIMEOUT` (padrão 600 s). Um modelo menor costuma responder mais rápido, com menor qualidade. O padrão é `llama3.2`; `WIREPEEK_MODELO` seleciona outro modelo já instalado. As instruções ficam em `config\instrucoes_ia.pt.txt` e `config\instrucoes_ia.en.txt`. Se o guia ativo estiver ausente ou inválido, o programa usa instruções padrão no idioma atual e avisa. A resposta é uma avaliação auxiliar, não substitui as regras locais.

- O risco é decidido pelas regras; a IA só pode subi-lo um degrau se citar fatos verificados nos dados.
- A resposta traz resumo, por quê, hipóteses, lacunas e o que verificar.

## Dados locais e privacidade

O Wirepeek não envia dados à internet. O DNS é lido do cache do Windows; a análise por IA usa o serviço local do Ollama. Histórico, logs e relatórios permanecem no computador.

| Caminho | Conteúdo |
|---|---|
| `dados\wirepeek.db` | Histórico de conexões por até 30 dias, confiança, linha de base e pares de beaconing aceitos. |
| `logs\wirepeek.log` | Eventos, alertas, ações e erros. Rotação em 5 MB, até 5 cópias; limites de 60 INFO e 200 alertas por minuto. |
| `relatorios\` | Arquivos HTML e JSON gerados pela tecla `e`. |

O histórico e os relatórios podem conter IPs, domínios acessados e caminhos locais. O JSON também inclui nome do computador e usuário. Compartilhe esses arquivos com cuidado.

O cache DNS é atualizado a cada 30 segundos. Só são exibidos domínios resolvidos recentemente; as entradas expiram.

## Resources (English)

- Fixed footer order: Search | Filter | Group | Pause | AI Analysis | Trust | Baseline | Wireshark | Locals | History | PT/BR | Log | Refresh | Quit.
- The main table groups connections by program by default; press `g` to switch between grouped and full-list views.
- Click a group to open or close it; scroll or drag the footer to see more keys. Every key also works by clicking.
- Wireshark-style display filters support fields, operators, and IP CIDR notation.

### Main screen shortcuts

| Key | Action |
|---|---|
| `/` | Search by program, PID, port, IP, domain, path, or process chain. |
| `f` | Cycle the connection filters. |
| `g` | Toggle grouping by program. |
| `h` | Open history; `t` changes the period and `/` searches. |
| `a` / `A` | Run the same contextual local Ollama analysis: selected connection/group or, with no selection, the overview. |
| `e` | Generate the Log (HTML and JSON report). |
| `c` | Mark or unmark the program as trusted. |
| `w` | Copy the Wireshark filter for the selected connection. |
| `l` | Hide or show local connections without alerts. |
| `b` | Open the baseline; `r` starts a reset. |
| `p` | Pause or resume automatic updates. |
| `r` | Refresh connections; in the baseline, start a reset. |
| `i` | Switch the interface language between English (EN) and Brazilian Portuguese (PT/BR). |
| `q` | Quit. |

### Display filter

In the search box (`/`), text without filter syntax remains a word search. Expressions accept quoted values and are case-insensitive. `ip` and `port` match either endpoint; `ip ==` also accepts CIDR.

| Field | Meaning |
|---|---|
| `program` / `programa`, `pid`, `proto` | Program, process ID, and protocol. |
| `ip`, `local`, `remote` / `remoto` | IP address or local/remote endpoint. |
| `port` / `porta`, `porta_local`, `porta_remota` | Local and remote ports. |
| `state` / `estado`, `dest` / `destino`, `listening` / `escutando` | State, destination type (`local`, `rede`, `externo`), and listening status. |
| `domain` / `dominio`, `path` / `caminho`, `user` / `usuario` | Domain, path, and user. |
| `service` / `servico`, `level` / `nivel`, `trusted` / `confiavel`, `new` / `nova` | Service, level (0–2), and flags. |

Operators: `==`, `!=` (with `*` and `?` wildcards), `~` (contains), `>`, `<`, `>=`, `<=`, `in (a, b)`, `and`, `or`, `not`, `&&`, `||`, `!`, and parentheses. Expressions are limited to 300 characters and nesting depth 20.

```text
program == chrome* and port == 443
dest == externo and level >= 1
ip == 10.0.0.0/8 and not trusted
port in (3389, 445)
```

### Local AI

The local Ollama runs on `127.0.0.1`. Press `a` or `A` for the same contextual analysis: the selected connection or group, or the overview when nothing is selected. CPU generation may take time: configure `WIREPEEK_IA_CTX` (default 6144), `WIREPEEK_IA_MAX` (default 20 connections), and `WIREPEEK_IA_TIMEOUT` (default 600 s). A smaller model usually responds faster, with lower quality. The default model is `llama3.2`; `WIREPEEK_MODELO` selects another installed model.

- Rule levels determine risk; the AI may raise it by only one step when it cites facts verified in the data.
- The response includes a summary, why, hypotheses, gaps, and checks to perform.
