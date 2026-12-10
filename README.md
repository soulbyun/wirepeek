# Wirepeek

Monitor local de conexões TCP/UDP e processos. Projetado para estudos de rede e segurança com LLMs.

## Recursos

- Tabelas de programa, PID, protocolo, endereços, estado e detalhes do processo.
- Regras para portas, serviços expostos, caminhos, nomes de componentes do Windows e cadeia de processos.
- Linha de base local e detecção de beaconing por histórico SQLite.
- Domínios externos obtidos do cache DNS do Windows, sem consulta à internet.
- Busca, filtros, histórico de 30 dias, lista de confiança e ocultação de conexões locais.
- Filtro de exibição estilo Wireshark, com campos, operadores e CIDR para IP.
- Agrupamento das conexões por programa, com expansão para ver os detalhes de cada conexão.
- Relatórios HTML e JSON com resumo e conexões atuais.
- Análise opcional por Ollama 3.2/qwen3.5:2b local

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
