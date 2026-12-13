# Proposta de evolução da otimização

Análise de 13/12/2026. O planejamento original está abaixo. A implementação local posterior já inclui revisão de TEMP com 7/14/30 dias, arquivos sem alteração há 3/6/12 meses, inventário de programas, preferências persistentes, histórico de limpeza, observação opcional de execução, busca, ordenação, filtros, progresso e cancelamento.

Validação: 13 testes locais passaram, incluindo interface Electron, API, limpeza de um arquivo descartável criado pelo teste, datas, links, alterações concorrentes e persistência. O serviço compilado também foi aberto e sua interface/API verificadas. Foi acrescentado um workflow de testes Windows; a execução no GitHub depende do envio das alterações ao repositório.

O histórico de execução começa com a ativação pelo usuário; não reconstrói os meses anteriores. Arquivos são classificados por modificação, com uso desconhecido explícito. Caches adicionais por aplicativo, evidências históricas do Windows e desinstalação integrada permanecem extensões futuras. O botão atual encaminha a revisão da desinstalação ao Windows.

## Situação atual

`scanner.mjs` oferece revisão por data de modificação (180 dias, somente no ano corrente) e revisão de TEMP (7 dias, também limitada ao ano corrente). Não há inventário de aplicativos nem histórico de utilização. A interface já confirma a limpeza e o backend revalida os candidatos antes de enviá-los à Lixeira.

## Experiência proposta

Três áreas: **Temporários**, **Arquivos para revisar** e **Programas para revisar**. Uma análise geral preenche as três, com progresso e cancelamento. As ações são separadas por categoria.

Cada resultado mostra nome, localização, tamanho ou estimativa, motivo da sugestão, data relevante e qualidade da evidência. Oferecer filtros, ordenação por tamanho e opção persistente de manter/ignorar. Dados pessoais ficam desmarcados por padrão.

### Temporários

- Começar por TEMP do usuário, mantendo o intervalo padrão de 7 dias, ajustável. Validar datas sem restringir ao ano corrente.
- Ampliar posteriormente com regras explícitas por cache e aplicativo, incluindo condições de exclusão e necessidade de fechar o programa. Uma extensão `.bak`, `.old` ou `.cache` fora de uma localização conhecida não basta para classificar um arquivo como descartável.
- Ignorar arquivos bloqueados, alterados desde a análise, links/reparse points e caminhos fora das raízes aprovadas. Revalidar os diretórios ancestrais e o destino efetivo antes da ação.
- Não apagar recursivamente uma pasta apenas porque a data dela é antiga. Avaliar seu conteúdo e recusar mudanças concorrentes.
- Usar a Lixeira quando suportado e informar quando a operação não puder ser reversível. Não recorrer silenciosamente à exclusão permanente.
- Exibir quantidade enviada à Lixeira e falhas. Não chamar a soma desses bytes de espaço efetivamente liberado: os dados podem continuar ocupando o disco na Lixeira.
- Encaminhar limpeza de componentes do Windows às ferramentas de armazenamento do próprio sistema.

### Arquivos para revisar após três meses

- Adotar três meses de calendário como padrão, com cálculo definido para meses de durações diferentes; oferecer 6 e 12 meses. Não rotular 90 dias como exatamente três meses.
- Examinar inicialmente Downloads e pastas pessoais escolhidas pelo usuário, incluindo localizações redirecionadas/OneDrive. Não hidratar arquivos apenas online para medi-los ou sugeri-los.
- Usar a última modificação para a categoria **sem alteração há três meses**, mantendo explícito que isso não comprova falta de uso.
- Usar evidências de abertura quando disponíveis como sinais complementares, com origem, limitações e cobertura temporal. Último acesso do sistema de arquivos não prova abertura humana e pode ter atualização desativada ou adiada.
- Na ausência de evidência suficiente, mostrar **uso desconhecido**, sem afirmar inatividade. Uma ausência de registros não comprova ausência de uso.
- Remover a restrição ao ano corrente. Datas inválidas, futuras ou discrepantes vão para revisão de metadados e não para seleção automática de limpeza.
- Oferecer abrir localização, manter/ignorar e enviar os selecionados à Lixeira. Pastas de projetos e backups merecem revisão específica, sem seleção automática por idade.

### Programas para revisar após três meses

- Inventariar aplicativos do usuário e da máquina, contemplando instalações 32/64 bits e aplicativos empacotados. Tratar portáteis como uma categoria de cobertura parcial.
- Mostrar nome, publicador, versão e tamanho estimado quando disponível; não confundir tamanho declarado com espaço garantido após desinstalar.
- Não usar data de instalação, atualização ou modificação do executável como data de último uso. A data `InstallDate` do Windows Installer pode mudar em manutenção do produto.
- Classificar como **última execução conhecida há mais de três meses**, **sem execução observada durante período coberto** ou **uso desconhecido**, conforme a evidência real. Um evento antigo isolado não prova ausência de execuções posteriores.
- Se for necessário coletar histórico próprio, torná-lo opcional, local e com retenção limitada. Mostrar desde quando há observação e suas lacunas; não prometer reconstruir retroativamente os três meses anteriores.
- Excluir de recomendações automáticas drivers, runtimes compartilhados, componentes do Windows e ferramentas de segurança. Considerar aplicativos que trabalham em segundo plano e outras contas do computador antes de inferir desuso.
- Começar com **Revisar nos aplicativos instalados**, usando a integração já existente com as configurações do Windows. Uma futura desinstalação integrada deve usar fluxo validado do aplicativo/sistema, com confirmação individual. Nunca apagar a pasta em Program Files como substituto da desinstalação.

## Contratos e execução

- Separar coletores de temporários, arquivos e aplicativos. Cada sugestão tem categoria, evidência, confiança, ação permitida e tamanho com indicação de estimativa.
- Criar trabalhos assíncronos de otimização com identificador, progresso, cancelamento, limites e indicação clara de resultados incompletos. Hoje `/api/cleanup/scan` aguarda o relatório inteiro.
- Deduplicar raízes e itens; limitar memória, concorrência e duração. Manter inventário de aplicativos separado do catálogo de arquivos.
- Persistir apenas preferências, exceções e histórico necessário, com tratamento de corrupção e sem envio externo.
- Revalidar cada item no momento da limpeza e registrar sucessos/falhas. Para programas, atualizar o inventário depois da desinstalação.

## Ordem de implementação sugerida

1. Temporários e arquivos: corrigir corte temporal, separar categorias, adicionar três meses, motivos, filtros, progresso/cancelamento e métricas corretas de espaço.
2. Programas: inventário, tamanho estimado e ação de revisão/desinstalação pelo Windows, exibindo uso desconhecido quando necessário.
3. Evidências de utilização: validar fontes do Windows e, se necessário, oferecer observação local opcional com cobertura explícita.
4. Caches adicionais, exceções persistentes e histórico de limpeza.

## Validação necessária

Testar virada de ano, fim de mês/ano bissexto, datas inválidas, arquivo recente, arquivo bloqueado, alterações durante a análise, links e diretórios redirecionados, permissões, análise cancelada e limites atingidos. Usar pastas de teste isoladas.

Nos aplicativos, testar inventário duplicado, tamanho desconhecido, atualização recente, execução em segundo plano e ausência/lacunas de histórico. Não recomendar desinstalação por ausência de registro nem remover componentes compartilhados como se fossem aplicativos independentes.

## Referências

- [Microsoft: comportamento do NTFS e último acesso](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/fsutil-behavior).
- [Microsoft: propriedades do registro de desinstalação](https://learn.microsoft.com/en-us/windows/win32/msi/uninstall-registry-key).
- [Microsoft: configurações do Sensor de Armazenamento](https://learn.microsoft.com/windows/configuration/storage/storage-sense).
