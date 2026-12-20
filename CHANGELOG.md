# Atualizações

## 0.15.0 — 20/12/2026

- Progresso da preparação do motor no painel principal: fases, porcentagem de cópias conferidas, quantidade e volume; carga das assinaturas permanece indeterminada.
- Planejamento e checagem de espaço antes das cópias, com reserva para snapshot, expansão e margem. Falha de consulta ou espaço insuficiente impede preparação sem apagar arquivos pessoais.
- Encerramento cancela início pendente também durante descoberta, verificação e espera pela limpeza anterior; nenhuma inicialização tardia é permitida nesses casos.
- Componente que cresce após o planejamento é recusado; cópias parciais são removidas e fontes preservadas.

## 0.14.0 — 19/12/2026

- AppContainer passa a ser obrigatório no motor residente padrão, com token sem capacidades, limites de recursos e recusa de confirmação com isolamento rebaixado.
- Launcher usa cópias verificadas por sessão, ACLs apenas nas cópias, ambiente mínimo e lista explícita de três handles herdados para stdio privado.
- Guardian observa o serviço por handle de processo com identidade de criação conferida; saída do serviço/launcher termina o parser pelo Job Object.
- Cancelamento, falha e recarga de bases aguardam a limpeza anterior; manutenção preserva sessões ativas, metadados inválidos e caminhos redirecionados.
- Interface mostra isolamento confirmado e falha do motor; desktop deixa de reutilizar silenciosamente backend de outra versão.
- Troca de backend usa encerramento autenticado e respeita operações ativas, sem encerrar limpeza/quarentena/restauração em andamento.
- Testes de AppContainer com pipes, permissões, ambiente, cancelamento, queda do parser/serviço, cópias órfãs, junctions, proteção de sessão ativa e atualização de backend.

## 0.13.0 — 18/12/2026

- Contagens de cobertura do ClamAV: resultados, limites/análises parciais, erros e não processados; cancelamento preserva o que ficou pendente.
- Totais de detecção e avisos independentes da retenção de detalhes, com quantidades omitidas explícitas.
- Barra de cobertura expansível, legenda acessível e motivos longos recolhidos após os três primeiros.
- Laboratório AppContainer descartável com token verificado, nenhuma capacidade de rede, ambiente mínimo, controles positivos e negativos de acesso, saída de rede negada e bloqueio de filhos.
- Opção de integração em laboratório com runtime oficial verificado, cópias de bases e fixture benigna; entrada/saída especial excluída do worker de produção por compilação condicional.
- O AppContainer não foi ativado por padrão no aplicativo; a integração do launcher com o protocolo residente permanece como próxima etapa.

## 0.12.1 — 18/12/2026

- Indicador de capacidade do catálogo, incluindo posições livres e registros inválidos preservados.
- Exportação JSON autenticada de todos os registros válidos, sem conteúdo de amostras.
- Remoção explícita de registro revisado, sem apagar origem ou quarentena; conferência de revisão recusa ações sobre catálogo modificado.
- Novos testes para estados protegidos, nova detecção concorrente, persistência, exportação, download e confirmação/cancelamento na interface.

## 0.12.0 — 18/12/2026

- Catálogo persistente de achados independente do histórico de 60 operações, com importação dos relatórios existentes.
- Revisão, quarentena e restauração atualizam o estado do item; uma nova detecção volta a pedir revisão.
- Ações pelo catálogo continuam disponíveis após o relatório original sair do histórico, com conferência do conteúdo antes da movimentação.
- Atalho no painel, filtros por estado, paginação e identidade/motivos em detalhes.
- Limite de 3.000 registros com prioridade para pendências e aviso de excesso, sem apagar pendências para abrir espaço.
- Cancelamento durante a preparação do motor não consome o limite de falhas repetidas.
- Testes de persistência, conteúdo alterado, expiração do histórico, remediação e interface.

## 0.11.0 — 14/12/2026

- Manifesto de integridade para 33 executáveis, bibliotecas e certificados oficiais do ClamAV, com recusa de componentes alterados, redirecionados ou extras.
- Análise sobre cópias privadas verificadas por SHA-256, sem bloquear o arquivo original durante o processamento nativo.
- Job Object Windows com 2 GiB de memória, 25% da CPU total, prioridade abaixo do normal e criação de processos filhos impedida.
- Worker sem limites confirmados ou com resposta de conteúdo divergente é rejeitado; ausência de fallback automático sem limites.
- Conteúdo criptografado e limites de análise são classificados como cobertura parcial.
- Lock de histórico considera identidade de criação do processo e não confunde PID reutilizado com serviço ativo; gravações tardias após encerramento são recusadas.
- Encerramento aguarda quarentena/restauração e protege a reserva de início de operações.
- Testes sequenciais, renderização de software nas fixtures e sondagem real dos limites Windows sem carregar bases de malware.

## 0.10.0 — 13/12/2026

- Processo residente por usuário separado da janela, sessão privada autenticada, ícone de bandeja, reconexão e recuperação supervisionada de falhas.
- Inicialização com Windows opcional, controles explícitos de encerramento e recusa de encerrar durante operações pendentes.
- Worker privado usando libclamav 1.5.5, base carregada uma vez, sem porta de rede para o motor, com cancelamento e limites de reinício.
- Conferência de SHA-256 e bloqueio de leitura durante a análise nativa; achados com identidade instável não autorizam quarentena.
- Fila e inventário preservados atomicamente para recuperar análises de leitura e mudanças desde o último inventário.
- Progresso por arquivo no motor persistente, estado do serviço e quantidade de assinaturas no painel.
- Encerramento da CLI libera o worker; definições preparadas pelo desktop também são reconhecidas pela CLI.
- Testes de protocolo, cancelamento, falhas, recarga de base, sessão, persistência e ciclo de vida da interface.

## 0.9.0 — 13/12/2026

- ClamAV selecionado por padrão e disponível no desenvolvimento após preparar o pacote oficial.
- Atualização de definições com exclusão de execuções concorrentes, teste pelo FreshClam, data de conferência, botão manual, espera após falhas e diagnóstico no painel.
- Monitoramento opcional por eventos e conferência periódica, com fila serial limitada, espera de estabilidade, recusa de links e preferência persistente.
- Cobertura explícita para arquivos existentes ao ativar/conectar, períodos com aplicativo fechado, limites e indisponibilidade de eventos.
- Indicador de fila, arquivos analisados, perdas por limite/falha, último relatório e achados para revisão sem remoção automática.
- Relatórios com motivos de análise parcial e motores não executados diferenciados de zero achados.
- Testes de atualização, cancelamento, falhas, estabilidade, fila, links e cobertura.

## 0.8.0 — 13/12/2026

### Interface

- Painel único com atividade, progresso circular, mapa de espaço e histórico em gráficos clicáveis.
- Um painel de detalhes substitui as abas permanentes de análise, limpeza, quarentena, ajustes e relatórios.
- Categorias e pastas maiores permitem explorar arquivos sob demanda; o mapa sinaliza quando ficou anterior à última limpeza.
- Confirmações internas com navegação por teclado, rolagem e botões acessíveis em janelas menores.
- Seletores separados para arquivo e pasta, janela ajustada à área útil do monitor e perfil desktop próprio.

### Operações e otimização

- Histórico persistente das últimas 60 operações, com totais agrupados e exportação em JSON.
- Limpeza executada pelo serviço, com reconexão do acompanhamento ao recarregar a interface.
- Recuperação do último estado após interrupção, identificando itens sem confirmação e sem repetir exclusões automaticamente.
- Limpeza por lotes de até dez arquivos com revalidação individual e parada cooperativa.
- Revisão de arquivos sem alteração há 3, 6 ou 12 meses e TEMP com 7, 14 ou 30 dias, incluindo anos anteriores.
- Busca, filtros, ordenação, escolha de subpasta pessoal e exceções persistentes pela opção “Manter”.
- Inventário de programas tradicionais e da Store; observação opcional de execução, local e desligada por padrão.
- Sugestões limitadas de arquivos semelhantes por nome/tamanho, sem afirmar conteúdo duplicado.

### Análise e segurança

- Motor estático 0.3.0: reutilização de resultados após conferir o SHA-256 do arquivo inteiro, considerando extensão, versão do motor e assinaturas.
- Correção da cobertura parcial indevida e redução do falso positivo no código-fonte das regras.
- Quarentena com permissões restritas, metadados autenticados por HMAC, chave protegida por DPAPI, registro de recuperação e restauração sem sobrescrita.
- Validação da origem das chamadas IPC e controle de instância única da interface.
- Atualização de `tar` para a série 8; removido o alerta alto observado, com 11 pacotes moderados ainda sinalizados na cadeia de desenvolvimento.

### Distribuição e validação

- Instalador por usuário para Windows x64, além do build portátil e do serviço.
- 18 testes locais aprovados, incluindo API, interface, operações persistentes e quarentena.
- Workflow Windows para testes e compilação do serviço.
- Preparação única do runtime Electron antes dos testes paralelos, evitando downloads concorrentes em um checkout limpo.
- Nova captura do painel e documentação dos recursos e limites.

O instalador gerado localmente permanece sem assinatura digital de publicador. A versão continua experimental e não substitui o Microsoft Defender.
