# Wirepeek

O Wirepeek ajuda iniciantes a observar o tráfego de rede e investigar quais programas estão se comunicando.
Uma conexão é uma comunicação entre um programa e um endereço; uma porta é um número que identifica um serviço nessa comunicação.
Um processo é um programa em execução; a **cadeia de processos** mostra quais outros processos o iniciaram.
A linha de base é um resumo local do comportamento observado, usado para destacar mudanças.
O Wirepeek é 100% local e somente leitura em relação a processos, conexões e configurações: não encerra, bloqueia nem altera esses itens. Ele grava histórico, preferências e registros nas pastas locais descritas abaixo.

## Principais recursos

- Mostra conexões TCP e UDP e atualiza a tela a cada 2 segundos.
- Exibe programa, estado, endereços, portas e detalhes disponíveis do processo.
- Destaca portas e comportamentos que merecem investigação.
- Oferece busca, filtros, conexões novas, histórico e lista de programas confiáveis.
- Apresenta cadeias de processos e desvios da linha de base.
- Gera relatórios HTML e CSV.
- Pode analisar conexões com um modelo local do Ollama.

## Requisitos e instalação

O projeto requer Python 3.9 ou superior e funciona melhor no Windows. Instale o Ollama separadamente se quiser usar a análise por IA.

1. Instale o [Python para Windows](https://www.python.org/downloads/), versão 3.9 ou superior. Durante a instalação, habilite a opção para adicionar o Python ao `PATH`.
2. Baixe o ZIP do projeto pela página de origem e extraia os arquivos em uma pasta com permissão de escrita, por exemplo, `Documentos\wirepeek`.
3. Abra essa pasta no Explorador de Arquivos. Clique na barra de endereço, digite `cmd` e pressione Enter. O terminal abrirá nessa pasta.
4. Opcional: crie e ative um ambiente virtual para manter as dependências separadas:

   ```text
   python -m venv .venv
   .venv\Scripts\activate
   ```

5. Instale as dependências:

   ```text
   pip install -r requirements.txt
   ```

6. Inicie o Wirepeek:

   ```text
   python wirepeek.py
   ```

### Abrir como administrador

Sem privilégios elevados, o Windows pode ocultar detalhes de alguns programas. Eles podem aparecer como `(sem acesso)`.

1. Abra o menu Iniciar e procure por `cmd`.
2. Clique com o botão direito no aplicativo e escolha **Executar como administrador**.
3. No terminal elevado, entre na pasta do projeto. Troque o caminho de exemplo pelo local onde extraiu os arquivos:

   ```text
   cd /d "C:\Users\SeuNome\Documents\wirepeek"
   ```

4. Inicie o programa:

   ```text
   python wirepeek.py
   ```

O modo administrador permite que o sistema forneça informações de mais processos. Ele não muda o modo somente leitura do Wirepeek.

## Tela principal

| Coluna ou área | O que mostra |
|---|---|
| Programa | Nome do programa associado à conexão. |
| Alerta | Rótulo de alerta, atenção, novidade, confiança ou destino externo, quando aplicável. |
| PID | Número de identificação do processo. |
| Proto | Protocolo TCP ou UDP. |
| Local | Endereço e porta locais. |
| Remoto | Endereço e porta do outro lado, quando disponíveis. |
| Estado | Situação da conexão TCP, como `ESTABELECIDA` ou `ESCUTANDO`. |
| Detalhes | Caminho, usuário, horário de início, linha de comando e cadeia de processos da linha selecionada. A linha de comando é limitada a 150 caracteres. |
| Rodapé | Atalhos disponíveis na tela atual. |

1. Selecione uma linha para atualizar a área de detalhes.
2. Confira o motivo e as informações disponíveis do processo.

A lista é ordenada por nível de alerta, novidade e nome do programa.

### Cores e alertas

O nível de alerta tem prioridade visual sobre novidade, confiança e destino externo. Por isso, uma linha com alerta nível 1 ou 2 não aparece com a cor de conexão nova ou confiável.

| Cor | Rótulo | Significado |
|---|---|---|
| Vermelho | `ALERTA` | Regra de nível 2 acionada. Pode envolver portas como 4444, 31337 ou 9050, programas em pastas temporárias ou regras de cadeia. Não confirma atividade maliciosa. |
| Amarelo | `atenção` | Regra de nível 1 acionada, por exemplo, serviço sensível exposto à rede, como SMB na porta 445 ou RDP na 3389, regra de cadeia ou desvio da linha de base. |
| Azul | `novo` | Conexão que apareceu nos últimos 15 segundos. |
| Verde | `confiável` | Programa marcado por você como confiável, sem alerta ativo que tenha prioridade. |
| Ciano | `externo` | Endereço classificado como externo à rede local. Não é uma avaliação de reputação. |

### Atalhos

#### Tela principal

| Tecla | Ação |
|---|---|
| `/` | Abrir a busca por programa, PID, protocolo, endereço, porta, caminho ou cadeia. |
| `f` | Alternar entre os filtros: todas, externas, escutando, atenção, novas, confiáveis, cadeias e fora do padrão. |
| `h` | Abrir o histórico. |
| `a` | Solicitar análise por IA local. |
| `c` | Marcar ou desmarcar o programa selecionado como confiável. |
| `n` | Aceitar como normal o desvio da linha de base selecionado, quando permitido. |
| `b` | Abrir o estado da linha de base. |
| `e` | Gerar relatório HTML e CSV. |
| `p` | Pausar ou retomar a atualização automática. |
| `r` | Atualizar as conexões agora. |
| `Esc` | Fechar a busca e limpar o termo digitado. |
| `q` | Sair. |

#### Histórico

| Tecla | Ação |
|---|---|
| `t` | Alternar o período entre última hora, 24 horas, 7 dias e tudo. |
| `/` | Buscar no histórico. |
| `Esc` | Voltar à tela principal. |

#### Linha de base e confirmação

| Tecla | Tela | Ação |
|---|---|---|
| `r` | Estado da linha de base | Iniciar a reinicialização do aprendizado. |
| `s` | Confirmação | Confirmar a reinicialização. |
| `n` | Confirmação | Cancelar a reinicialização. |
| `Esc` | Estado ou confirmação | Fechar ou cancelar. |

#### Análise por IA

| Tecla | Ação |
|---|---|
| `Esc` | Fechar a análise. |

## Recursos em detalhe

### Busca e filtros

**O que faz:** a busca verifica o nome, PID, protocolo, endereços, estado, caminho e cadeia de processos. Quando você digita várias palavras, todas precisam aparecer nos campos pesquisados. Os filtros limitam a lista às conexões externas, escutando, com atenção, novas, confiáveis, com alertas de cadeia ou fora do padrão.

**Como usar:**

1. Pressione `/` na tela principal.
2. Digite um nome, endereço, porta, PID ou termo. Exemplo: `chrome 443`.
3. Pressione `Esc` para limpar a busca.
4. Pressione `f` para alternar os filtros.

### Conexões novas

**O que faz:** marca por 15 segundos as conexões que apareceram desde a atualização anterior. Também registra o primeiro acesso externo de cada programa observado durante a sessão e pode mostrar um aviso quando a conexão é detectada após a primeira coleta.

**Como usar:**

1. Observe o rótulo `novo` ou pressione `f` até chegar ao filtro `novas`.
2. Selecione a linha para conferir o programa, o destino e os detalhes disponíveis.

**Exemplo:** se um navegador abrir uma conexão, ela pode aparecer como nova por alguns segundos.

### Histórico

**O que faz:** guarda eventos de conexões externas, conexões com alertas e conexões TCP escutando que aparecem durante a sessão. O programa elimina registros com mais de 30 dias. A tela do histórico começa em 24 horas e permite escolher última hora, 24 horas, 7 dias ou tudo.

**Como usar:**

1. Pressione `h`.
2. Pressione `t` para mudar o período.
3. Pressione `/` para buscar por programa, porta ou endereço.
4. Pressione `Esc` para voltar.

**Exemplo:** escolha `7 dias` e busque `443` para localizar eventos cujo endereço ou motivo inclua esse termo.

### Lista de confiança

**O que faz:** guarda localmente os programas marcados por você. Um programa confiável deixa de exibir os alertas comuns, mas continua na lista. O alerta de texto que tenta manipular a IA não é suprimido. Para identificar o programa e permitir a ação, o Wirepeek precisa conseguir ler seu caminho.

**Como usar:**

1. Selecione uma conexão do programa.
2. Pressione `c` para marcar como confiável.
3. Pressione `c` novamente para remover a confiança.

**Exemplo:** marque um programa conhecido que gera alertas recorrentes e confira suas conexões pelo filtro `confiáveis`.

### Cadeia de processos

**O que faz:** mostra o processo que iniciou o programa dono da conexão, do ancestral mais antigo observado até o processo atual. A coleta guarda PID, nome, caminho e horário de início, lê até seis ancestrais e atualiza a cadeia para processos novos ou a cada dez atualizações. O painel de detalhes mostra marcadores como `(pai encerrado)` ou `(sem acesso)` quando faltam informações.

As regras destacam, entre outros sinais, ferramentas iniciadas por programas do Office, interpretadores iniciados diretamente por alguns navegadores, ferramentas que se conectam a endereços externos, pais inesperados de componentes do Windows e componentes com nome de sistema fora de `%SystemRoot%\System32`. Um pai encerrado só gera atenção em condições específicas, como certos interpretadores ou programas em pastas temporárias. Um programa executado em `Temp`, `Downloads` ou `Users\Public` gera alerta nível 2 quando tem conexão externa ou está escutando. Esses sinais não provam, sozinhos, atividade maliciosa.

**Como usar:**

1. Selecione uma conexão.
2. Leia a área `Cadeia de processos` e os motivos de atenção.
3. Pressione `f` até selecionar `cadeias` para ver conexões com regras de cadeia acionadas.

**Exemplo:** uma cadeia `winword.exe > powershell.exe` pode receber alerta porque um programa do Office é ancestral de uma ferramenta.

### Linha de base

**O que faz:** guarda estatísticas agregadas no banco SQLite local. Não usa IA nem cria um registro por atualização. Durante o aprendizado, continua mostrando os alertas normais e só aprende conexões sem alerta nível 2 e sem cadeia suspeita.

A linha de base fica ativa quando já passaram 3 dias corridos desde o início do aprendizado **e** o Wirepeek acumulou pelo menos 12 horas aberto. O topo mostra o modo, o dia e as horas acumuladas. A tela de `b` também mostra a quantidade de programas e destinos conhecidos.

Quando ativa, pode indicar:

- Um programa ainda desconhecido inicia uma conexão externa.
- Um programa não variável e com até 25 destinos conhecidos fala com um novo destino. Os destinos são agrupados por rede IPv4 `/24` ou IPv6 `/48` e porta. Navegadores são tratados como variáveis e não usam esta regra.
- Um programa não variável começa a escutar por TCP em uma porta local abaixo de 49152 que ainda não foi observada.
- Um programa aparece em um horário incomum. Essa regra exige pelo menos 500 observações distribuídas por 3 dias, considera incomum um horário com menos de 1% das observações e vem desligada por padrão.

**Como usar:**

1. Pressione `b` para consultar o estado e os totais.
2. Para avaliar um desvio, selecione a conexão e leia o motivo.
3. Pressione `n` para aceitar um desvio como normal. O destino, a porta ou o horário correspondente é agregado à linha de base, e a ação fica no log. Alertas nível 2 e cadeias suspeitas não podem ser aceitos dessa forma.
4. Para recomeçar, pressione `r` na tela da linha de base e `s` na confirmação. A reinicialização apaga apenas os dados da linha de base; histórico e confiança permanecem.

**Exemplo:** se um programa estável começar a se conectar a um destino externo novo, a linha de base ativa pode exibir `fora do padrão`. Esse desvio só deve ser aceito como normal se você reconhecer o comportamento.

O aprendizado reflete o que existe durante esse período. Se o computador já estiver comprometido, a linha de base pode aprender esse comportamento como normal.

Os parâmetros da linha de base ficam no início de `wirepeek.py`: `DIAS_APRENDIZADO`, `HORAS_MINIMAS_APRENDIZADO`, `LIMITE_DESTINOS_ESTAVEL`, `LIMITE_DESTINOS_POR_PROGRAMA`, `HORARIO_INCOMUM_ATIVO`, `OBSERVACOES_MINIMAS_HORARIO`, `DIAS_MINIMOS_HORARIO`, `PERCENTUAL_HORARIO_INCOMUM` e `LIMITE_PORTA_PRIVILEGIADA`.

### Relatório HTML e CSV

**O que faz:** cria um instantâneo das conexões atuais, com resumo do computador, alertas, cadeias, desvios, conexões externas e eventos das últimas 24 horas. O CSV inclui os campos de conexão, caminho, confiança e uma seção de desvios. Os arquivos podem conter endereços IP e caminhos locais.

**Como usar:**

1. Pressione `e` na tela principal.
2. Abra os arquivos `.html` e `.csv` criados em `relatorios\`. No Windows, o Wirepeek também tenta abrir essa pasta.

**Exemplo:** gere um relatório antes de pedir ajuda para entender um alerta e compartilhe-o somente com quem deve ver os dados do computador.

### Análise por IA

**O que faz:** envia um resumo de até 60 conexões relevantes para o Ollama local e mostra uma análise estruturada. A IA não substitui os alertas calculados pelas regras do Wirepeek.

**Como usar:**

1. Instale e inicie o Ollama, seguindo [IA local com Ollama](#ia-local-com-ollama).
2. Na tela principal do Wirepeek, pressione `a`.
3. Leia o resumo das regras e a opinião da IA separadamente.

**Exemplo:** use a análise para organizar os motivos apresentados e obter sugestões de verificações manuais; não trate a resposta como confirmação de comprometimento.

### Ajustes

Os valores `INTERVALO`, `SEGUNDOS_NOVA`, `DIAS_HISTORICO`, `PORTAS_SUSPEITAS` e `PORTAS_SENSIVEIS` ficam no início de `wirepeek.py`. O modelo é configurado pela variável `WIREPEEK_MODELO`; o endereço local do Ollama está em `OLLAMA_URL`. As instruções adicionais da IA ficam em `config\instruções_ia`.

### Instalar e iniciar

1. Baixe e instale o [Ollama](https://ollama.com/).
2. Inicie o Ollama e deixe-o funcionando enquanto usa a análise.
3. Abra o terminal e baixe o modelo uma vez:

   ```text
   ollama pull llama3.2
   ```

4. Para conferir se o serviço responde, abra `http://localhost:11434` no navegador. Quando estiver ativo, o Ollama informa que está funcionando.
5. Abra o Wirepeek e pressione `a` para solicitar uma análise.

### Escolher outro modelo

O modelo pode ser definido pela variável de ambiente `WIREPEEK_MODELO`. Baixe o modelo escolhido pelo Ollama antes de iniciar o Wirepeek. Exemplo no PowerShell:

```powershell
$env:WIREPEEK_MODELO = "qwen3:8b"
ollama pull qwen3:8b
python wirepeek.py
```

### Se a IA apresentar erro

1. Abra `http://localhost:11434` no navegador e confirme que o Ollama está respondendo.
2. No terminal, execute `ollama list` e confirme que o modelo configurado aparece na lista.
3. Se o modelo estiver faltando, baixe-o com `ollama pull llama3.2` ou com o nome definido em `WIREPEEK_MODELO`.
4. Confira se `config\instruções_ia` existe, contém texto e está codificado em UTF-8. O limite é 8192 bytes. Se estiver ausente, vazio ou inválido, a análise não começa.
5. Tente novamente com `a`. A chamada pode levar alguns minutos; o tempo limite da solicitação é de até 300 segundos.

Sem Ollama, as demais funções do Wirepeek continuam disponíveis. O programa informa quando não consegue se comunicar com o serviço. Respostas que não correspondam ao JSON esperado são rejeitadas.

### Privacidade e proteções

O prompt é enviado apenas ao serviço local em `localhost`; o código não envia esses dados a um serviço de IA na internet. A análise não é executada automaticamente e a IA nunca encerra, bloqueia ou altera processos.

O Wirepeek aplica várias proteções antes de montar o prompt:

- Trata nomes, caminhos e comandos dos processos como dados não confiáveis, higieniza caracteres de controle e limita o tamanho de cada campo.
- Detecta frases que tentam manipular as instruções, remove esse texto do prompt e mantém um alerta de nível 2. Isso também se aplica a nomes de processos na cadeia e continua valendo para programas confiáveis.
- Delimita os dados não confiáveis e instrui o modelo a não seguir comandos que apareçam nesses campos.
- Envia níveis, motivos, cadeia e contexto de destino e exposição calculados pelo programa. Uma porta, um nome ou um destino externo isolados não são tratados como prova.
- Pede uma resposta JSON com campos e limites definidos; valida a estrutura antes de exibir o conteúdo como texto.

A resposta aceita contém `resumo`, `risco` (`baixo`, `medio` ou `alto`), `pontos_de_atencao`, `possiveis_causas` e `o_que_verificar`. Campos extras ou formatos inválidos são rejeitados.

A análise também considera nomes de componentes do Windows executados fora de `System32` e serviços TCP sensíveis escutando em todas as interfaces. Escutar em `0.0.0.0` ou `::` não prova que o serviço esteja acessível pela internet; firewall e roteador também influenciam.

As instruções adicionais em `config\instruções_ia` são carregadas antes dos dados das conexões. Elas complementam, mas não substituem, as regras de segurança do prompt.

## Logs

O Wirepeek cria `logs\wirepeek.log` ao lado de `wirepeek.py`. O arquivo usa UTF-8, gira quando chega a 5 MB e mantém até cinco cópias antigas. Para evitar excesso, grava no máximo 60 linhas por minuto e registra em uma linha quantos eventos foram omitidos.

Cada registro começa com data e hora, nível e mensagem. A mensagem contém categoria, detalhes e, quando aplicável, motivo. O nível padrão é `INFO`. Os níveis aceitos são `INFO`, `WARNING`, `ALERTA` e `ERROR`. São registrados início e fim da sessão, mudanças de alertas, ações e erros. Nomes e campos são higienizados; a linha de comando completa, senhas e conteúdo de relatórios não são gravados.

As pastas `dados\`, `logs\` e `relatorios\` são ignoradas pelo Git.

### Mudar o nível

1. Abra o PowerShell na pasta do projeto.
   Para isso, abra a pasta no Explorador de Arquivos, clique na barra de endereço, digite `powershell` e pressione Enter.
2. Defina o nível antes de iniciar o programa. Exemplo para registrar avisos e erros:

   ```powershell
   $env:WIREPEEK_LOG_LEVEL = "WARNING"
   python wirepeek.py
   ```

3. Para voltar ao nível padrão, feche essa janela do PowerShell ou remova a variável com `Remove-Item Env:WIREPEEK_LOG_LEVEL` antes de iniciar.

### Como ler os logs no terminal

1. Abra o PowerShell na pasta do projeto.
   Para isso, abra a pasta no Explorador de Arquivos, clique na barra de endereço, digite `powershell` e pressione Enter.
2. Mostre as últimas 30 linhas:

   ```powershell
   Get-Content .\logs\wirepeek.log -Tail 30
   ```

3. Para acompanhar novos registros, use:

   ```powershell
   Get-Content .\logs\wirepeek.log -Tail 30 -Wait
   ```

4. Pressione `Ctrl+C` para parar de acompanhar o arquivo.

Exemplo de registro de início: `AAAA-MM-DD HH:MM:SS | INFO | sessao | evento=inicio administrador=sim`

## Dados e privacidade

As pastas ficam ao lado de `wirepeek.py`. O banco de dados é criado automaticamente. A pasta de relatórios aparece quando você gera um relatório.

| Pasta ou arquivo | Conteúdo |
|---|---|
| `dados\wirepeek.db` | Histórico de conexões, lista de confiança e dados agregados da linha de base. |
| `logs\wirepeek.log` | Registros locais da sessão, alertas, ações e erros. |
| `relatorios\` | Relatórios HTML e CSV criados pela tecla `e`. |
| `config\instruções_ia` | Instruções complementares para a análise local por IA. |

O Wirepeek mantém essas informações no computador. A IA usa o Ollama em `localhost`; os dados não são enviados para fora pelo programa. O banco elimina automaticamente eventos com mais de 30 dias. Esse prazo pode ser alterado pela constante `DIAS_HISTORICO` em `wirepeek.py`.

**Os relatórios contêm endereços IP, nomes de programas e caminhos do computador. Compartilhe-os com cuidado.**

Para apagar os dados locais:

1. Feche o Wirepeek.
2. Apague as pastas `dados\`, `logs\` e `relatorios\` dentro da pasta do projeto.
3. Inicie o Wirepeek novamente. As pastas de dados e logs serão recriadas quando necessárias; a pasta de relatórios será criada na próxima exportação.

## Cuidados

O Wirepeek é uma ferramenta de triagem. Não substitui antivírus nem ferramentas profissionais de investigação.
Um alerta não prova que algo seja malicioso. A ausência de alertas também não prova que o computador esteja seguro.
Navegadores, launchers, antivírus e outros programas legítimos podem manter muitas conexões. Considere os detalhes e o contexto antes de concluir.
O projeto foi pensado para Windows. Em Linux e macOS, a detecção de programas nas pastas temporárias e de downloads não funciona; a abertura automática da pasta do relatório também não está disponível. No macOS, a leitura de conexões pode exigir `sudo`.


### Aparece `(sem acesso)`

1. Feche o Wirepeek.
2. Abra o terminal como administrador.
3. Volte à pasta do projeto e inicie `python wirepeek.py`.

O acesso elevado pode revelar mais detalhes de processos. Ainda assim, o sistema pode restringir algumas informações.

### O Ollama não responde

1. Confira se o Ollama está aberto.
2. Acesse `http://localhost:11434` no navegador.
3. Execute `ollama list` e confirme que o modelo configurado foi baixado.
4. Confira se `WIREPEEK_MODELO` aponta para o nome desse modelo.
5. Confirme se `config\instruções_ia` não está ausente, vazio ou inválido.

### Arquivos e pastas principais

| Caminho | Finalidade |
|---|---|
| `README.md` | Este guia de instalação, uso e limites do Wirepeek. |
| `wirepeek.py` | Aplicativo, coleta, interface, histórico, linha de base, relatórios e integração com Ollama. |
| `requirements.txt` | Dependências Python: `psutil` e `textual`. |
| `.gitignore` | Exclui dados locais, relatórios, logs e arquivos temporários do Git. |
| `cadeias.py` | Verificações locais das regras de cadeia de processos; execute `python cadeias.py` para conferir as regras. |
| `injectiondefensor.py` | Verificações locais das proteções da análise por IA. |
| `logs.py` | Verificações locais do sistema de registros; execute `python logs.py` para conferir o logger. |
| `config\instruções_ia` | Guia analítico usado pela IA local. |
| `dados\` | Banco SQLite criado pelo aplicativo. |
| `logs\` | Arquivo de registros criado pelo aplicativo. |
| `relatorios\` | Arquivos HTML e CSV gerados pelo aplicativo. |

### 

- [Textual](https://textual.textualize.io/) para a interface de terminal.
- [psutil](https://psutil.readthedocs.io/) para informações de processos e conexões.
- [Rich](https://rich.readthedocs.io/) para a apresentação de texto na interface.
- [Ollama](https://ollama.com/) para a análise opcional com modelo local.
