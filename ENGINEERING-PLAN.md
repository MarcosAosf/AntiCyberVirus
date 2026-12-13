# Plano técnico do AntiCyberVirus

## Estado atual — 0.8.0

O painel unificado, histórico persistente de 60 operações, recuperação após interrupção, exportação JSON, mapa de espaço e cache estático após conferência de SHA-256 estão implementados. A quarentena recebeu permissões restritas e metadados autenticados; o instalador Windows é gerado localmente, ainda sem assinatura digital de publicador.

Permanecem como limites a cobertura experimental do motor, a ausência de proteção própria em tempo real, os alertas moderados da cadeia de desenvolvimento e a necessidade de um certificado de publicação. O conteúdo das amostras em quarentena não é criptografado, e a proteção não cobre código malicioso na mesma conta ou com privilégios administrativos. Consulte [README.md](README.md) e [CHANGELOG.md](CHANGELOG.md) para o comportamento atual.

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
