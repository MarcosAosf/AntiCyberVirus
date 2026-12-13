# Avaliação do arquivo otimização.bat

Arquivo examinado: `otimização.bat`, fornecido pelo autor, em 13/12/2026. O arquivo foi somente lido; nenhum de seus comandos foi executado e ele não foi incorporado como script executável ao aplicativo.

## Decisão de integração

Vale oferecer ajustes individuais com explicação e revisão pelo usuário. A nova página **Ajustes do Windows** abre oito páginas oficiais: energia, gráficos, capturas, Modo de Jogo, inicialização, mouse, armazenamento e aplicativos instalados. Os botões apenas abrem a página: não ativam nem desativam configurações.

Temporários e revisão de arquivos/programas já têm seus próprios fluxos com seleção, confirmação e acompanhamento no AntiCyberVirus.

| Função do BAT | Avaliação e integração |
|---|---|
| HAGS | Acesso a Gráficos do Windows. A disponibilidade depende do hardware; o texto do BAT não demonstra ganho universal de desempenho. |
| Core Parking | Precisa de avaliação por equipamento e modo de energia; não foi criado um comando para manter todos os núcleos ativos. |
| Game Bar/DVR | Acesso a Capturas e Modo de Jogo, para o usuário ajustar suas preferências. |
| Mouse/teclado | Acesso às preferências de mouse; valores do Registro não foram tratados como preferência universal. |
| Energia | Acesso às configurações do Windows. O BAT descarta o GUID retornado por `powercfg -duplicatescheme` e tenta ativar o GUID de origem, sem verificar o resultado. |
| Serviços de telemetria e relatórios | Não houve desativação de serviços; a mudança exige avaliar suas consequências e guardar a configuração anterior. |
| Hibernação | Não houve execução de `powercfg -h off`. Uma eventual integração deve explicar a mudança funcional e permitir restaurar o estado anterior. |
| Dynamic Tick | Não incluído como ajuste de desempenho: a Microsoft documenta essa opção de BCDEdit para depuração. |
| TEMP, Windows Temp, Prefetch, Update, logs e Lixeira | A revisão de TEMP existente foi preservada. A limpeza de componentes do sistema foi encaminhada às ferramentas de armazenamento do Windows. |
| Resíduos de jogos e pastas vazias | O código só procura certas pastas sem conteúdo; não confirma que um jogo foi desinstalado. Não foi adicionado apagamento recursivo de Program Files. |

## Problemas concretos encontrados

- Diversas operações suprimem os erros e mostram sucesso independentemente do código de saída. Falta verificação de elevação e de pré-requisitos.
- “Aplicar tudo” reúne mudanças independentes de hardware, preferências e remoção de dados numa única ação.
- “Restaurar” grava valores fixos e não consulta um backup. Também não repõe todos os valores alterados: por exemplo, os limiares do mouse e a velocidade do teclado ficam sem restauração correspondente.
- A duplicação de um plano de energia gera um novo GUID quando não se fornece um destino; o script não captura esse identificador para a ativação seguinte.
- A limpeza usa exclusão direta e inclui o esvaziamento da Lixeira, removendo a possibilidade de revisão/restauração dos itens enviados para ela.

## Revisão da interface implementada

- Tipografia, contrastes, espaçamentos e alturas de botões padronizados; campos e caminhos longos se adaptam à largura disponível.
- Navegação em cinco páginas: visão geral, proteção, otimização, quarentena e ajustes.
- Preferências recolhíveis e detalhes técnicos da análise sob demanda.
- Confirmações e avisos dentro do aplicativo, com foco inicial em Cancelar nas confirmações, suporte a Escape e área de mensagem rolável.
- Diálogo de detecções com lista rolável e ações que permanecem dentro da janela.
- Fluxos de quarentena/restauração recuperam os botões após falhas de rede.
- Seletores separados para arquivo e pasta: no Windows, o seletor do Electron não oferece os dois modos simultaneamente.
- Janela inicial limitada à área útil do monitor, com tamanho mínimo adaptável.

## Fontes

- [Microsoft: páginas oficiais de configurações](https://learn.microsoft.com/windows/apps/develop/launch/launch-settings-app).
- [Microsoft: powercfg e duplicatescheme](https://learn.microsoft.com/en-us/windows-hardware/design/device-experiences/powercfg-command-line-options).
- [Microsoft: BCDEdit /set e disabledynamictick](https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/bcdedit--set).
- [Electron: diálogos e seleção de arquivos/pastas](https://www.electronjs.org/docs/latest/api/dialog).
