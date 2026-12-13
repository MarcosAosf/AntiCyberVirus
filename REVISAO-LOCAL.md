# Revisão local do AntiCyberVirus

Data: 13/12/2026. Versão revisada: 0.7.3, commit `5c4bb32`.

## Cópia local

A pasta local do projeto existia com apenas um `.git`, sem commits, arquivos ou remoto. O repositório solicitado foi baixado para ela e a branch `main` passou a acompanhar `origin/main`. Foram recuperados os 20 arquivos versionados. Esta revisão não instalou dependências nem gerou o aplicativo desktop.

## O que já está bem encaminhado

- Separação entre interface, API local, scanner e integração desktop.
- API restrita a loopback, com token temporário, validação de Host/Origin e CSP.
- Electron com sandbox, isolamento de contexto e Node desabilitado no renderer.
- Hash SHA-256, limites de descoberta e concorrência, cancelamento cooperativo e distinção entre suspeita heurística e detecção.
- Limpeza revisável pela Lixeira e conferência de hash na quarentena.
- Documentação reconhece a cobertura experimental do motor e a ausência de proteção própria em tempo real.

## Achados prioritários

### 1. Alta: erro confirmado na cobertura da análise

Em `scanner.mjs:433`, a cobertura fica em `own_engine.engine.coverage`. Em `scanner.mjs:640`, o contador consulta `own_engine.coverage`, que não existe nos registros do motor próprio. Isso conta arquivos completos como amostras parciais e afeta o resultado agregado. A CLI também consulta o campo errado em `anticybervirus.mjs:29`.

Verificação: a análise local de `LICENSE` leu um arquivo, sem erros, com `engine.coverage = full_file_static`, mas retornou `partial_sample = 1` e `result = partial`. O mesmo ocorreu pela API.

Melhoria: definir um único contrato de resultado para todos os motores, corrigir os consumidores e adicionar regressões para arquivo pequeno, arquivo acima de 16 MiB e falha de leitura.

### 2. Alta: inicialização desktop incompleta em um checkout novo

O README orienta `npm ci` e `npm run desktop`, mas `desktop/main.cjs:45–48` exige `dist/AntiCyberVirusService.exe`. Esse arquivo não está no Git e o script `desktop` não gera o serviço. A instalação de dependências, isoladamente, não resolve essa etapa.

Melhoria: executar o servidor com Node no modo de desenvolvimento ou adicionar uma etapa `predesktop` que gere o serviço. Alternativamente, documentar `npm run build:exe` antes da abertura. Oferecer mensagem clara quando o serviço estiver ausente. Achado confirmado por inspeção do fluxo; a janela Electron não foi executada.

### 3. Alta: revisar dependências de desenvolvimento e empacotamento

`npm audit --package-lock-only --ignore-scripts --json` sinalizou 12 pacotes: 1 de severidade alta (`tar`) e 11 moderados, incluindo dependências transitivas de `electron-builder`. Os números representam pacotes sinalizados, não 12 falhas independentes. A auditoria não demonstra que as falhas sejam alcançáveis no aplicativo distribuído.

Melhoria: atualizar a cadeia de build com revisão do lockfile e validar o empacotamento no Windows. A sugestão automática incluiu trocar `electron-builder` para outra versão principal; por isso não deve ser aplicada sem avaliação de compatibilidade. Separar a análise de risco do build daquela do serviço e do runtime Electron.

### 4. Média: falso positivo confirmado no próprio código-fonte

A análise de `scanner.mjs` retornou `suspicious` pela regra `process-injection-api-combination`. As strings de APIs presentes na definição da própria regra são suficientes para dispará-la. O marcador de empacotador também foi encontrado, mas permanece informativo.

Melhoria: diferenciar texto, código-fonte e executáveis; para PE, considerar imports efetivamente interpretados e contexto estrutural. Criar um conjunto benigno de regressão, incluindo o próprio projeto, e medir falsos positivos antes de aumentar regras. Evitar simplesmente liberar arquivos pelo nome.

### 5. Alta antes de uso amplo: endurecer a quarentena

O armazenamento atual mantém bytes originais e metadados JSON no perfil do usuário. A própria documentação informa ausência de isolamento por ACL. A restauração usa caminhos dos metadados e verifica previamente se o destino existe, mas ainda precisa de um contrato de integridade e garantias robustas contra alterações concorrentes.

Melhoria: validar o esquema do manifesto, derivar o caminho da amostra pelo identificador dentro da quarentena, aplicar permissões restritas compatíveis com restauração, serializar operações e garantir criação/restauração sem sobrescrita. Registrar transações e recuperar operações interrompidas. Este ponto foi avaliado por leitura; não houve movimentação de arquivos do usuário nem teste de adulteração.

### 6. Média: inconsistências entre motores, CLI e painel

- Registros adicionados por Defender/ClamAV em `scanner.mjs:678,691` não incluem `own_engine.findings`; a CLI itera esse campo sem valor padrão em `anticybervirus.mjs:30`. Isso pode interromper a saída humana quando houver um achado externo ausente dos registros locais.
- O painel usa somente `findings_count.detected` em `public/app.js:173`; pode mostrar zero detecções confirmadas quando um motor externo reportou detecção.
- O callback local emite `done: true` antes dos motores externos (`scanner.mjs:663`). Convém distinguir conclusão de etapa da conclusão do trabalho.
- O limite de 2.000 registros do motor próprio precisa sinalizar especificamente achados omitidos e oferecer paginação/exportação; hoje o usuário pode não conseguir revisar todos eles. Os registros externos também devem respeitar uma política explícita de limites.

Melhoria: normalizar resultados e estados em uma camada comum e testar combinações com motores simulados. Esses caminhos externos não foram executados nesta revisão.

### 7. Média: testes automatizados e documentação

Não há suíte de testes versionada, script `test` ou workflow de CI no checkout. `start.cmd` recomenda Node 20, enquanto `package.json` exige Node >=26.9. `ANALYSIS.md` mistura observações históricas com decisões antigas que dizem não haver quarentena ou incorporação de ClamAV, divergindo da versão atual.

Melhoria: testes com `node:test`, CI Windows para scanner/API/build e um guia único de instalação validado em checkout limpo. Marcar explicitamente as decisões históricas e atualizar o estado atual.

## Próximos passos recomendados

1. Corrigir cobertura e inicialização desktop; criar testes de regressão para ambos.
2. Normalizar contratos de motores, contadores e estados de cancelamento/progresso.
3. Revisar dependências e endurecer quarentena antes de distribuição mais ampla.
4. Medir falsos positivos e desempenho com arquivos benignos e fixtures controladas.
5. Automatizar CI e só então ampliar recursos de detecção e distribuição assinada.

## Verificações realizadas e limites

- Node local: `v26.14.0`; npm: `11.21.3`.
- `node --check`: oito arquivos JavaScript passaram.
- Leitura local de `LICENSE` e do próprio `scanner.mjs`, sem motores externos.
- Cancelamento com sinal previamente abortado: passou.
- API: acesso sem token retornou 403; interface autenticada retornou 200; criação de análise retornou 202 e terminou como `completed`.
- Auditoria do lockfile consultou o registro npm; não instalou pacotes.
- O servidor temporário foi encerrado após o teste.

Não foram executados malware, varredura de disco, limpeza, quarentena, restauração, Defender, ClamAV, interface gráfica ou build desktop. A revisão não mede eficácia antivírus nem substitui testes de integração dos fluxos não exercitados. O código-fonte original permanece sem alterações; este relatório é o único arquivo acrescentado.
