# AntiCyberVirus

Aplicativo desktop experimental para Windows com análise local de arquivos, limpeza revisável e um painel de acompanhamento em português. **Versão atual: 0.15.0.**

[Baixar instalador 0.15.0 para Windows x64](https://github.com/MarcosAosf/AntiCyberVirus/releases/download/v0.15.0/AntiCyberVirus-Setup-0.15.0-x64.exe).

> Complementa a proteção do Windows. Não substitui o Microsoft Defender nem oferece proteção própria em tempo real.

![Painel unificado do AntiCyberVirus 0.8.0](assets/dashboard-0.8.0.png)

*Captura real da interface em ambiente de teste, com arquivos descartáveis e resultados ilustrativos. Não representa uma avaliação de eficácia antivírus.*

## Novidades da versão 0.15.0

- **Preparação visível:** fases e barra no painel principal para a verificação, planejamento, cópia e carga do motor. As cópias conferidas mostram porcentagem, quantidade e volume; a carga de assinaturas continua sem porcentagem estimada.
- **Espaço antes de copiar:** o planejamento soma os componentes e as bases e exige espaço adicional para entrada de até 100 MiB, expansão de até 256 MiB e margem de 64 MiB. Falta de espaço ou falha de consulta impede a preparação; nenhum arquivo pessoal é removido para abrir espaço.
- **Cancelamento do início:** encerrar durante descoberta de bases, verificação ou espera da limpeza anterior impede início tardio do parser e não consome o limite de falhas.
- **Mudanças durante planejamento:** componentes que mudam de tamanho antes da cópia são recusados; cópias continuam verificadas e fontes preservadas.

O espaço é uma checagem inicial, não uma quota ou garantia contra consumo por outros programas. A porcentagem descreve apenas as cópias verificadas, não o progresso total da varredura.

## Novidades da versão 0.14.0

- **AppContainer no fluxo padrão do ClamAV:** o launcher inicia o parser sem capacidades de rede, verifica o token real e aplica também os limites de memória, CPU e processos. A análise não é transferida automaticamente para um parser sem isolamento se essa preparação falhar.
- **Cópias e permissões por sessão:** runtime oficial verificado, bases e snapshots ficam em uma sessão privada. O parser lê as cópias autorizadas e escreve na pasta de trabalho. As pastas originais não recebem permissões adicionais.
- **Comunicação privada:** apenas os três handles de stdin/stdout/stderr são herdados. O ambiente do parser é reconstruído sem herdar segredos ou configurações de bibliotecas do usuário.
- **Ciclo de vida supervisionado:** o parser é associado ao Job antes de executar. O encerramento do launcher ou do serviço termina seu parser. Cancelamento e recarga de definições aguardam a limpeza da sessão anterior.
- **Recuperação:** sessões reconhecidas de processos encerrados podem ser recolhidas na próxima preparação. PID e data de criação são conferidos; perfis ativos, caminhos redirecionados e registros inválidos são preservados.
- **Atualização do backend:** ao abrir o desktop novo, um serviço de outra versão só é substituído por encerramento autenticado e sem operação ativa. Uma limpeza ou análise em andamento impede a troca; conclua a operação e abra novamente. Uma interface antiga já aberta deve ser encerrada pela bandeja antes de iniciar a nova versão.
- **Estado visível:** a interface identifica o parser em AppContainer e apresenta falhas de isolamento como motor indisponível.

Arquitetura, validação e limites estão em [docs/appcontainer-default.md](docs/appcontainer-default.md). O AppContainer reduz permissões do parser; não oferece bloqueio antes da execução, autoproteção contra a mesma conta/administrador nem registro como antivírus substituto na Segurança do Windows.

## Novidades da versão 0.13.0

- **Cobertura do motor:** contagens separadas de arquivos com resultado, análise parcial/limites, erros e não processados. Uma análise limitada deixa de aparecer como execução completa do ClamAV.
- **Totais sem truncamento:** detecções e avisos continuam sendo contados após o limite de 2.000 detalhes e 100 avisos individuais. O relatório informa quantos foram omitidos e orienta dividir o alvo para revisão.
- **Interface de cobertura:** barra expansível com legenda e descrição acessível; listas longas de motivos deixam apenas os três primeiros visíveis, com os demais em detalhes.
- **AppContainer em laboratório:** launcher descartável sem capacidades de rede, ambiente de variáveis mínimo e ACLs alteradas apenas nas fixtures temporárias. Verifica leitura autorizada, escrita na pasta de trabalho, leitura privada negada, escrita em fonte negada, saída de rede negada e criação de filho bloqueada. O teste remove o perfil ao encerrar.
- **ClamAV real no laboratório:** compilação especial analisa uma fixture benigna usando cópias verificadas do runtime oficial e das definições. O modo especial não é compilado no worker distribuído.

Na versão 0.13.0 o AppContainer era uma prova separada. A integração ao caminho padrão está na versão 0.14.0, descrita acima.

Execução, controles e limites da prova estão em [docs/appcontainer-lab.md](docs/appcontainer-lab.md). O comando `npm run lab:sandbox` não usa malware real nem altera o runtime instalado.

## Novidades da versão 0.12.1

- **Capacidade visível:** indicador de posições ocupadas, livres e registros inválidos preservados.
- **Exportação local:** JSON com todos os registros válidos e seus estados, caminhos, hashes e motivos; não inclui conteúdo dos arquivos. A API exige autenticação.
- **Manutenção por registro:** a opção fica nos detalhes dos itens revisados. Confirmação explícita e conferência da revisão impedem remoção de uma pendência recém-detectada. A ação não apaga o arquivo original nem o conteúdo da quarentena.
- **Sem exclusões silenciosas:** um registro removido pode reaparecer em nova análise com detecção. Exportações não são importadas como fonte confiável de remediação.

## Novidades da versão 0.12.0

- **Catálogo persistente de achados:** alertas de análises manuais e do monitor são preservados em uma pasta própria, independente do histórico das últimas 60 operações. Relatórios existentes são importados na primeira abertura.
- **Revisão e remediação:** estados para revisar, revisado, em quarentena e restaurado. Marcar um item como revisado não cria exclusão de análise: uma nova detecção reabre a revisão. Restaurar um item volta a pedir atenção.
- **Acesso após expiração do histórico:** um achado registrado continua acessível para revisão e quarentena mesmo depois de seu relatório sair do histórico. A identidade do arquivo é conferida novamente antes de movimentá-lo.
- **Interface compacta:** atalho com contagem de itens para revisar, filtros por estado, páginas de 50 registros, identidade SHA-256 e ações no painel de análise existente.
- **Retenção limitada e explícita:** até 3.000 registros; itens que pedem revisão são preservados prioritariamente. Se todos os espaços estiverem ocupados por pendências, o painel informa que há achados sem registro próprio. Arquivos de registro inválidos são preservados e não autorizam ações.
- **Cancelamento na preparação:** cancelar a carga inicial do motor deixa de contar como falha e não aciona a espera por falhas repetidas.

O catálogo contém metadados locais, não cópias das amostras. As amostras ficam na quarentena separada. O catálogo não é imutável contra código malicioso executando na mesma conta. Os limites de análise e de detalhes dos relatórios continuam se aplicando.

## Recursos da versão 0.11.0

- **Integridade dos componentes oficiais:** executáveis, bibliotecas e certificados são conferidos contra um manifesto de 33 componentes gerado do ZIP oficial fixado por SHA-256. Conteúdo alterado, links e bibliotecas/certificados extras impedem a execução. O manifesto é incorporado ao serviço compilado e ao desktop.
- **Cópias privadas para análise:** o processo principal prepara uma cópia limitada, verifica seu SHA-256 contra a análise estática e entrega somente essa cópia ao worker. O original fica livre para uso; uma mudança no conteúdo impede atribuição indevida de veredito. Cópias são removidas após o resultado, com novas tentativas breves se ainda houver um bloqueio de arquivo.
- **Orçamento do motor no Windows:** Job Object limita o worker a 2 GiB de memória, 25% da capacidade total de CPU, prioridade abaixo do normal e um processo ativo. O processo não pode criar filhos. Esses limites não constituem isolamento de rede ou AppContainer.
- **Sem rebaixamento silencioso:** um worker que não confirma seus limites ou responde com outro SHA-256 é rejeitado. Falhas na preparação não transferem automaticamente a análise para um processo sem os limites exigidos. O modo legado por clamscan exige configuração explícita no Windows (`ANTICYBERVIRUS_ALLOW_LEGACY_CLAMSCAN=1`) e não fornece esses limites.
- **Cobertura de conteúdo inacessível:** limites de tamanho/expansão e arquivos compactados/documentos criptografados são apresentados como cobertura parcial, sem transformar criptografia ou excesso de tamanho, por si só, em malware.
- **Recuperação e encerramento:** a identificação do dono do histórico inclui criação do processo para detectar reutilização de PID. Fechar um registro não permite gravações posteriores; quarentena/restauração em andamento impedem o desligamento do serviço.
- **Testes com menor concorrência:** suíte sequencial e renderização por software nas janelas de teste. O worker de sondagem é compilado separadamente para não substituir um componente em uso pelo aplicativo.

O projeto continua sem bloqueio antes da execução, sem isolamento de rede do worker e sem avaliação independente de eficácia. Os limites de recursos são aplicados somente ao worker nativo, não aos outros aplicativos do computador.

## Recursos da versão 0.10.0

- **Processo de proteção residente por usuário:** separado da janela, com reconexão autenticada por sessão privada, ícone próximo ao relógio, opção de iniciar com o Windows e recuperação supervisionada após falha. Fechar a janela a oculta; o menu do ícone oferece encerramento explícito. Não é um serviço privilegiado do SCM nem bloqueio por acesso.
- **ClamAV persistente:** worker Windows x64 usando `libclamav` oficial 1.5.5, carregando a base uma vez e recebendo solicitações por canais privados de entrada/saída. Não abre porta de rede para o motor. Mudanças nas definições recarregam o processo no próximo uso. Na versão 0.11, falhas no worker não acionam automaticamente a alternativa sem limites por `clamscan`.
- **Identidade do conteúdo:** o worker confere SHA-256 e mantém um bloqueio de leitura durante a análise nativa. Mudanças em relação à análise estática impedem atribuir o veredito ao novo conteúdo. Achados externos sem identidade estável não são oferecidos para quarentena.
- **Fila e inventário preservados:** snapshots atômicos com sincronização em disco, recuperação de pendências e conferência de mudanças desde o último inventário dentro dos limites. Somente análises de leitura podem ser repetidas na recuperação; limpezas nunca são retomadas automaticamente.
- **Progresso do motor:** contagem e percentual por arquivo no ClamAV persistente, quantidade de assinaturas carregadas e estado do processo no painel.
- **Encerramento controlado:** solicitações autenticadas recusam desligar com operações ativas. Atualizadores e motor são encerrados junto ao serviço; os registros são fechados após confirmação.

No teste local com definições oficiais, a preparação inicial levou cerca de 9–12 segundos; uma segunda análise de arquivo pequeno levou aproximadamente 24 ms sem recarregar a base. Isso mede latência nesses arquivos e nesta máquina, não eficácia contra malware ou desempenho de uma varredura completa.

## Recursos da versão 0.9.0

- **ClamAV selecionado por padrão:** preparação da base oficial, conferência de main/daily, atualização ao iniciar e verificação a cada hora enquanto aberto. Uma atualização bem-sucedida vale por 24 horas; falhas aplicam espera de seis horas antes de tentar novamente.
- **Estado explícito das definições:** ausentes, atualizadas, sem atualização confirmada, atualizando e indisponíveis. O painel mostra a última conferência, a falha e a próxima tentativa. FreshClam verifica e testa suas bases; o motor também precisa conseguir carregá-las para produzir resultado.
- **Monitoramento opcional:** Downloads e Área de Trabalho reconhecidos pelo Windows, pastas de inicialização e unidades que o Windows classifica como removíveis. Eventos e reconciliação periódica a cada minuto alimentam uma fila serial; a fila aguarda análises e limpezas em andamento, e usa um único arquivo por vez. Uma análise já iniciada precisa terminar ou ser cancelada antes de iniciar outra.
- **Arquivos estáveis antes de analisar:** espera de dois segundos após mudança e nova conferência de tamanho/data, recusa de links, pausa durante limpeza e limites visíveis (20 mil entradas de inventário, 500 pendências, até três tentativas em falhas de execução).
- **Achados para revisão:** botão no painel para o último achado, relatório por operação e quarentena somente após seleção e confirmação. Análises posteriores sem achados não escondem o último alerta da sessão.
- **Cobertura compreensível:** motivos do resultado parcial, arquivos com amostra completa/parcial e estados por motor. Um motor não executado não aparece como zero detecções.

### Limites do monitoramento

O monitor fica desligado inicialmente e pode ser ativado no painel. A preferência é preservada. No desktop residente, fechar a janela mantém o processo de proteção ativo, acessível pelo ícone próximo ao relógio. Encerrar a proteção pelo menu ou sair da sessão Windows a interrompe. A opção de iniciar com o Windows é explícita e não é ativada automaticamente.

A fila e o último inventário são preservados. Ao reabrir, o monitor confere pendências e alterações desde o último inventário dentro dos limites. Arquivos já existentes na primeira ativação ou ao conectar uma nova unidade exigem análise manual. Eventos podem ser perdidos; a reconciliação periódica reduz lacunas. Pastas `.git`, `node_modules`, Lixeira e pastas de sistema de volumes são ignoradas. Limites: 20 mil entradas de inventário e 500 pendências. Os relatórios ficam no histórico das últimas 60 operações. **O monitor não bloqueia execução nem substitui proteção por acesso do Windows.**

A atualização compartilhada de definições pode continuar após cancelar uma análise. Sem base main/daily, o ClamAV não produz veredito. Se a atualização falhar com uma base existente, a análise pode continuar com aviso de definições sem atualização confirmada. Sem certificado de publicador e sem validação independente de eficácia, o produto continua experimental.

## Recursos da versão 0.8.0

- **Painel unificado:** atividade, progresso circular, mapa de espaço e histórico em gráficos clicáveis. Listas, relatórios e ajustes abrem em um único painel de detalhes.
- **Limpeza acompanhada:** porcentagem de arquivos processados, envios confirmados à Lixeira, falhas, pendências, duração e estimativa restante. Parada entre lotes, sem interromper uma transferência já entregue ao Windows.
- **Histórico por operação:** até 60 operações preservadas, com totais agrupados, resultados individuais e exportação em JSON. Recarregar a interface reconecta o acompanhamento.
- **Recuperação após interrupção:** a próxima abertura identifica operações interrompidas e itens sem confirmação. Nenhuma exclusão é repetida automaticamente.
- **Mapa de espaço interativo:** categorias, pastas maiores, arquivos grandes e sugestões de semelhança por nome/tamanho. A interface informa quando o mapa é anterior à última limpeza.
- **Revisão por período:** arquivos sem alteração há 3, 6 ou 12 meses; temporários com pelo menos 7, 14 ou 30 dias. Opção “Manter” para retirar itens das sugestões.
- **Programas instalados:** inventário tradicional e da Store, tamanho estimado quando disponível e revisão da desinstalação nas configurações do Windows. Uso desconhecido é indicado explicitamente.
- **Reaproveitamento estático:** o SHA-256 do arquivo inteiro é conferido antes de reutilizar uma análise. O cache considera a extensão, a versão do motor e o banco de assinaturas.
- **Quarentena reforçada:** conferência de SHA-256, permissões restritas no Windows, metadados autenticados e restauração sem sobrescrita.
- **Interface adaptável:** diálogos internos, listas roláveis, seleção separada de arquivos/pastas e janela ajustada à área útil do monitor.
- **Distribuição e testes:** instalador por usuário, testes de interface e API, workflow Windows e atualização da dependência `tar`.

O histórico das mudanças está em [CHANGELOG.md](CHANGELOG.md).

## Executar no Windows

Requisitos de desenvolvimento: Windows x64, .NET Framework 4.x (compilador `csc.exe` do Windows) e Node.js **26.9 ou mais recente**. A instalação das dependências precisa de conexão com a internet.

```powershell
npm ci
npm run prepare:clamav
npm run build:native
npm run desktop
```

Também é possível abrir pelo arquivo `start-desktop.cmd` após instalar as dependências. No desenvolvimento, o Electron inicia o servidor com o Node instalado; não é necessário compilar o serviço antes de abrir.

| Comando | Função |
| --- | --- |
| `npm run desktop` | Abrir o aplicativo desktop |
| `npm start` | Iniciar somente o servidor local; a URL é exibida no terminal |
| `npm run scan -- "C:\caminho\arquivo" --json` | Analisar um arquivo ou pasta pela CLI |
| `npm test` | Executar os testes automatizados |
| `npm run build:exe` | Compilar o serviço local |
| `npm run build:desktop` | Gerar o aplicativo portátil para Windows x64 |
| `npm run build:installer` | Gerar o instalador por usuário para Windows x64 |

Artefatos gerados localmente:

- Serviço: `dist/AntiCyberVirusService.exe`.
- Portátil: `dist-desktop/AntiCyberVirus-0.15.0-x64.exe` (gerado por `npm run build:desktop`).
- Instalador: `dist-desktop/AntiCyberVirus-Setup-0.15.0-x64.exe`.

Os executáveis locais ainda estão **sem assinatura digital de publicador**. A assinatura depende da configuração de um certificado de publicação. O build não publica nem instala o aplicativo automaticamente. Instaladores e pacotes de terceiros não são armazenados no histórico Git.

## Análise de arquivos

O motor próprio calcula SHA-256 e usa um banco inicial de teste EICAR e heurísticas estáticas. A inspeção heurística cobre os primeiros 16 MiB; o hash cobre o arquivo inteiro. A descoberta tem limite de 100.000 arquivos e até três leituras concorrentes.

A análise rápida prioriza Downloads, Área de Trabalho, TEMP e pastas de inicialização, considerando executáveis, scripts, instaladores, documentos com macro e arquivos compactados. Também é possível escolher um arquivo/pasta ou solicitar a análise dos discos internos fixos.

ClamAV vem selecionado na interface; Microsoft Defender é opcional. As opções permitem desmarcar ambos, e o relatório explicita quais motores não executaram. Cada motor externo percorre o alvo novamente. O reaproveitamento estático não elimina a leitura para hashing nem substitui esses motores. Pode ser desativado em “Opções de análise”.

O empacotamento baixa o ClamAV oficial 1.5.5 para Windows x64 do [Cisco Talos](https://github.com/Cisco-Talos/clamav/releases/tag/clamav-1.5.5), caso ele ainda não esteja em `vendor/`, e verifica o SHA-256 esperado. O pacote tem aproximadamente 215 MB. Na abertura, o aplicativo agenda a preparação/atualização das definições oficiais pelo FreshClam. No desenvolvimento, `npm run prepare:clamav` prepara o ZIP; a próxima abertura o extrai e verifica o SHA-256 fixado antes da extração. O download inicial das definições pode demorar e depende da disponibilidade do CDN oficial.

## Limpeza, espaço e programas

A limpeza considera a pasta TEMP do usuário e pastas pessoais reconhecidas pelo Windows, incluindo localizações redirecionadas quando suportadas. Links e pastas de dependências, como `node_modules`, são ignorados conforme as regras da análise. Datas futuras ou anteriores a 1980 não entram na seleção por idade. A otimização não remove pastas recursivamente.

Os arquivos ficam desmarcados: a limpeza exige seleção e confirmação. O serviço compartilha uma instância do PowerShell entre até dez arquivos e revalida cada item antes de enviá-lo à Lixeira. Resultados sem confirmação exigem conferir a Lixeira e fazer uma nova análise antes de repetir a ação.

Limitações que a interface diferencia:

- **Sem alteração não significa sem uso.** A data de modificação não comprova quando um arquivo foi aberto pela última vez.
- O inventário não reconstrói retroativamente o histórico de programas. A observação opcional começa quando ativada, é local e fica desligada por padrão.
- A observação coleta amostras a cada minuto enquanto o aplicativo está aberto. Inclui processos em segundo plano, tem lacunas e não comprova desuso. Guarda até 1.000 identificadores de programas; registros com mais de 12 meses expiram nas próximas coletas.
- Tamanhos declarados por instaladores são estimados; programas portáteis não registrados podem não aparecer.
- O mapa mostra o tamanho lógico dos arquivos examinados, não o uso físico total do disco. A análise pode ser parcial, e arquivos de nuvem podem ocupar menos espaço local.
- Nomes e tamanhos iguais são apenas indícios de duplicação; o conteúdo não foi comparado nessa sugestão.
- Enviar à Lixeira pode não liberar espaço até esvaziá-la. Remover itens de pastas sincronizadas pode propagar a remoção para a nuvem.

A desinstalação e os ajustes de energia, gráficos, capturas, inicialização e mouse são revisados nas páginas oficiais do Windows. O aplicativo não executa comandos de desinstaladores obtidos do Registro nem aplica automaticamente o conjunto de mudanças do BAT analisado.

## Histórico, privacidade e recuperação

Os dados ficam no perfil local do usuário:

| Local em `%LOCALAPPDATA%/AntiCyberVirus/` | Conteúdo |
| --- | --- |
| `monitor.json` | Preferência local do monitoramento |
| `monitor-queue.json` e `monitor-baseline.json` | Pendências e último inventário para recuperação de análises |
| `runtime/session.json` | Sessão local privada para a interface reconectar ao processo residente |
| `EngineTemp/` | Temporários do motor e cópias privadas de análise; acesso restrito |
| `Desktop/ClamAV/database/update-state.json` | Conferências e falhas de atualização no desktop |
| `Threats/` | Catálogo de achados, revisão, quarentena e restauração; separado do histórico |
| `operations/` | Últimas 60 operações e seus resultados |
| `optimization.json` | Exceções, observação opcional e resumos de limpezas |
| `static-cache.json` | Análises estáticas reutilizáveis |
| `Quarantine/` | Amostras isoladas, metadados e chave de integridade |
| `Desktop/` | Perfil da interface desktop |

O serviço grava a intenção antes de mover cada lote e salva os resultados confirmados. Recarregar a interface recupera o acompanhamento de uma operação ativa. Se o serviço for encerrado, o registro é marcado como interrompido na próxima abertura, preservando os itens sem confirmação. Um relatório antigo não autoriza nova exclusão após reiniciar o serviço: é necessária uma nova análise.

O AntiCyberVirus não executa os arquivos examinados nem envia seu conteúdo para serviços externos. A API local usa loopback, token temporário e validação de origem. A interface utiliza isolamento de contexto, sandbox e permissões limitadas de comunicação com o Electron.

## Quarentena e limites de segurança

A quarentena confere SHA-256 e restringe permissões à conta atual e ao SYSTEM no Windows. Os metadados usam HMAC com chave protegida por DPAPI. A restauração não sobrescreve um destino existente; itens legados exigem escolher explicitamente onde restaurar.

O conteúdo das amostras **não é criptografado**. A proteção usa permissões, nome opaco e integridade, sem driver de isolamento. Não há proteção contra código malicioso executando na mesma conta ou com privilégios de administrador. A chave DPAPI pertence à conta Windows que criou os registros.

Este projeto continua experimental, com análise sob demanda e monitoramento opcional após mudanças. O banco de exemplo não é uma base abrangente de malware; heurísticas podem gerar falsos positivos. `no_detection` significa que as fontes selecionadas não relataram uma detecção conhecida, sem comprovar segurança. O aplicativo não bloqueia execução por acesso nem instala driver de kernel.

Na auditoria local de 13/12/2026, a atualização de `tar` para a série 8 removeu o alerta de severidade alta observado. Ainda foram sinalizados 11 pacotes com alertas moderados na cadeia de desenvolvimento/empacotamento, que precisam de revisão adicional.

## Validação e documentação

A versão 0.15.0 passou em **69 testes locais no Windows**, incluindo persistência e limite do catálogo, quarentena, restauração, revisão, exportação, interface e contagens de cobertura. A integração padrão cobre pipes privados, permissões, ambiente sem segredos herdados, cancelamento, queda do parser/serviço, limpeza de sessões, junctions e troca segura do backend. A preparação também cobre falta de espaço, falha de consulta, progresso, crescimento de componentes e encerramento antes de iniciar o parser. O estado e os próximos passos estão em [RETOMADA.md](RETOMADA.md).

O instalador 0.15.0 foi gerado e seu payload NSIS foi extraído e executado em perfil isolado. O serviço compilado e o desktop empacotado analisaram arquivo benigno pelo ClamAV 1.5.5, com integridade verificada e mais de 3,6 milhões de assinaturas. O caminho padrão confirmou `appContainer: true`, `capabilities: 0` e os limites de CPU/memória/processos. A validação conferiu a remoção das sessões ao encerrar. O teste não altera atalhos ou o registro de instalação existente. O instalador ainda não tem assinatura de publicador.

A versão 0.11.0 acrescenta testes de integridade, snapshots, orçamento do processo, rejeição de respostas com outro SHA-256 e reutilização de PID. A versão 0.10.0 acrescentou testes do motor persistente, recuperação da fila, sessão privada, fechamento de janela e recuperação após falha. A versão 0.9.0 passou em **23 testes locais**, incluindo atualização/cancelamento do ClamAV, fila e estabilidade do monitor, limites e cobertura, além dos testes anteriores, cobrindo API, interface adaptável, recarga durante limpeza, relatório agrupado, exportação, recuperação após interrupção, cache por conteúdo e integridade da quarentena. Os testes Windows usam diretórios isolados e arquivos descartáveis criados pelo próprio teste. O ClamAV oficial foi executado com definições reais sobre um arquivo benigno e sobre um arquivo descartável acima do limite de tamanho; limites de cobertura não são classificados como malware. Os testes simulados de atualização não substituem esse teste de integração nem uma avaliação independente de eficácia.

O [workflow Windows](https://github.com/MarcosAosf/AntiCyberVirus/actions/workflows/test.yml) executa os testes e compila o serviço em pushes e pull requests. Isso não equivale a um teste de eficácia contra malware.

- [Plano e evolução da otimização](PLANO-OTIMIZACAO.md).
- [Avaliação do BAT fornecido](ANALISE-OTIMIZACAO-BAT.md).
- [Plano de engenharia](ENGINEERING-PLAN.md).
- [Revisão inicial da versão 0.7.3](REVISAO-LOCAL.md).
- [Pesquisa defensiva histórica](ANALYSIS.md).

## Licença

O código original está sob [MIT](LICENSE). ClamAV é um projeto separado sob GPL-2.0; consulte os avisos incluídos no pacote oficial. Código, assinaturas e drivers proprietários de terceiros não são incorporados ao motor próprio deste projeto.
