# Plano técnico do AntiCyberVirus

## Estado atual — 0.15.0

O desktop possui processo de proteção residente por usuário, sessão local privada, reconexão, ícone de bandeja e recuperação supervisionada. O ClamAV oficial pode operar em worker persistente por stdio privado, com verificação de conteúdo, base recarregada após atualização e alternativa explícita por clamscan. A fila e o último inventário do monitor são persistidos atomicamente para repetir apenas análises de leitura. O painel oferece progresso real por arquivo, cobertura e estados de motor/serviço.

Ainda não há serviço privilegiado do SCM, minifiltro de bloqueio por acesso, provedor AMSI registrado, autoproteção contra a mesma conta ou administrador, instalador assinado ou avaliação independente de eficácia. O projeto não registra um antivírus substituto na Segurança do Windows e não desativa o Defender.

A versão 0.11 acrescenta verificação de integridade do runtime oficial, snapshots privados, validação da identidade de resposta e limites por Job Object Windows. Criptografia e limites de cobertura não são considerados malware automaticamente. Esses controles não equivalem a isolamento de rede ou AppContainer.

Próximas etapas: ampliar a validação do AppContainer em diferentes versões do Windows, políticas verificáveis, métricas de falsos positivos e atualizações autenticadas do próprio aplicativo. Componentes de bloqueio exigem laboratório Windows/WDK e cadeia de assinatura antes de instalação no endpoint em uso.

A versão 0.12 acrescenta catálogo persistente de alertas separado do histórico de operações, revisão sem exclusão de varreduras, ações de quarentena por identidade e acompanhamento de restauração. A interface reúne filtros e ações na área de proteção. Cancelar a preparação inicial do motor não consome o orçamento de falhas. Os registros locais do catálogo não oferecem autoproteção contra a mesma conta ou administrador.

A versão 0.12.1 permite exportar todos os registros válidos, acompanha a capacidade e oferece remoção por registro revisado com confirmação e controle de revisão. Remover metadados não altera o arquivo original, a quarentena nem as próximas análises. Importação de JSON para autorizar remediação não é suportada.

A versão 0.13 implementa uma prova AppContainer separada do caminho de produção. Ela valida token sem capacidades, permissões de fixtures, negação explícita de saída de rede e Job Object; o ClamAV oficial foi executado sobre fixture benigna dentro desse contexto. A próxima etapa é um launcher de produção com canais privados, lista explícita de handles herdados, ciclo de vida e recuperação verificados. O modo de laboratório é excluído do worker distribuído por compilação condicional. A produção também ganha contagens de cobertura e de detalhes omitidos sem truncar totais de detecção.

A versão 0.14 integra o launcher ao caminho residente padrão: cópias verificadas por sessão, ACLs nas cópias, ambiente mínimo, AppContainer sem capacidades, lista de três handles de pipes, guardian vinculado à identidade do serviço e limpeza protegida de perfis. A confirmação de isolamento é obrigatória; recarga, cancelamento e recuperação criam sessões novas. O desktop confere a versão do backend e respeita operações ativas antes da troca. A arquitetura e os limites estão em `docs/appcontainer-default.md`.

A versão 0.15 acrescenta planejamento de cópias, orçamento inicial de espaço, progresso por fase e cancelamento de inicializações pendentes. O percentual representa as cópias conferidas; a compilação da base do ClamAV não informa percentual. A checagem de espaço não é quota de disco e não impede consumo concorrente por outros programas.

## Plano original — versão 0.7.3

Este plano converte observações estruturais da pesquisa em arquitetura própria. Não reutiliza código, assinaturas, nomes internos ou regras proprietárias do Malwarebytes. A análise atual do produto é estática e parcial; a implementação abaixo é uma proposta do AntiCyberVirus.

## Arquitetura

1. **Interface e API local:** falar com um serviço local autenticado, limitado a loopback e protegido por token temporário. A UI apresenta estado e achados.
2. **Orquestrador em user mode:** análise rápida de locais prioritários ou varredura completa sob demanda, limite de 100.000 arquivos e até três leituras concorrentes no motor próprio.
3. **Motores substituíveis:** motor próprio inicial para SHA-256, banco de teste e heurísticas; resultado tipado (`no_detection`, `suspicious`, `detected`, `test_signature`, `partial`). Defender e ClamAV são opcionais. A análise individual executa o motor local e não consulta serviços externos.
4. **Detecção própria incremental:** começar por parsing seguro de formatos, SHA-256, regras assinadas e verificações heurísticas transparentes. Cada regra precisa de versão, justificativa, severidade, falso-positivo testável e procedência.
5. **Remediação:** a versão 0.7.3 implementa quarentena básica reversível, com hash validado, manifesto local e confirmação explícita. A limpeza valida data de modificação, ano corrente e tamanho e move apenas itens escolhidos à Lixeira. A otimização TEMP pede confirmação e exibe progresso. Ainda falta isolamento endurecido por ACL, proteção contra adulteração do manifesto e auditoria assinada; a quarentena não deve ser tratada como remediação de produção.
6. **Atualização:** manifesto autenticado por chave pública, pacotes versionados, validação de hash/assinatura, instalação atômica e rollback. A chave privada de assinatura nunca fica no cliente.

## Ciclo de uma varredura

A interface nativa observada no Malwarebytes separa operações de criação/início/pausa/retomada/cancelamento, estado/resultado, callbacks de progresso e callback de ameaça. No AntiCyberVirus, esse padrão pode ser implementado como um contrato próprio em user mode: estados `queued → running ↔ paused → completed|cancelled|error`, eventos tipados e cancelamento cooperativo. Os destinos internos do Malwarebytes não foram resolvidos, então essa proposta deriva apenas da forma da API, não reproduz seu comportamento ou implementação.

## Proteção em tempo real

O minifiltro `mbam.sys` observado confirma que produtos Windows podem separar callbacks de kernel e decisões do serviço user mode com uma porta de comunicação e filas assíncronas. Isso não é uma instrução para instalar ou copiar um driver. AntiCyberVirus deve continuar em user mode e usar o Defender até haver uma implementação própria de minifiltro, assinatura de driver, revisão de concorrência/IRQL, modelo de falhas, instalação/remoção limpa e testes em máquina virtual isolada.

Proteção de rede é uma área separada: WFP com política explícita, fail-open/fail-closed documentado, timeout, telemetria mínima e rollback. NDIS e injeção de pacotes não são necessários para o MVP.

## Fases

- **Fase A — implementada:** painel/CLI, dashboard, análise rápida de locais prioritários, varredura completa sob demanda, análise individual local, motor estático próprio experimental, Defender e ClamAV 1.5.5 optativos, progresso/cancelamento e limpeza manual de itens antigos.
- **Fase B — parcial:** quarentena básica com restauração e SHA-256; faltam isolamento ACL, histórico assinado e atualização autenticada do manifesto.
- **Otimização — inicial:** revisão por data de modificação, mínimo de 180 dias e limite inferior no início do ano corrente; o botão TEMP revisa a pasta temporária do usuário com mínimo de 7 dias. `node_modules` e caches de desenvolvimento são ignorados; todas as movimentações exigem confirmação e usam a Lixeira.
- **Fase C:** classificação por conteúdo e heurísticas com conjunto de testes benignos, EICAR e amostras não executáveis em VM, medição de falso positivo e limites de recursos.
- **Fase D:** piloto de monitoramento em user mode; avaliação de compatibilidade e lacunas antes de qualquer driver.
- **Fase E:** somente após revisão de segurança e cadeia de assinatura, proteção kernel em laboratório, instalada e removível sem deixar o endpoint sem proteção.

## Limites declarados

O protótipo 0.7.3 não é um antivírus total, não fornece detecção própria abrangente nem proteção em tempo real independente. A quarentena básica não fornece isolamento ACL endurecido. Um resultado sem detecção é inconclusivo. A engenharia reversa parcial do Malwarebytes guia a decomposição de subsistemas, mas não substitui validação de eficácia do AntiCyberVirus.
