# Ponto de retomada — 0.13.0

Atualizado em 18/12/2026.

## Entregue e validado

- Processo residente por usuário, bandeja, reconexão da interface e recuperação supervisionada.
- ClamAV oficial 1.5.5 em worker persistente, com canais privados de entrada/saída.
- Manifesto de 33 componentes oficiais; arquivos alterados, links e componentes extras impedem execução.
- Cópias privadas verificadas por SHA-256 e comparação da identidade no resultado.
- Job Object Windows: 2 GiB, 25% da CPU total, prioridade abaixo do normal e criação de processos filhos impedida.
- Fila e inventário preservados; recuperação repete somente análises de leitura.
- Encerramento protegido durante limpeza, quarentena e restauração; identificação de processo considera reutilização de PID.
- Catálogo persistente de até 3.000 alertas independente das últimas 60 operações, com revisão, quarentena, restauração e aviso de capacidade.
- Cancelar a preparação inicial do motor não é contado como falha.
- Capacidade do catálogo visível, exportação local autenticada e remoção explícita apenas de registros revisados; revisão concorrente impede ação obsoleta.
- Laboratório AppContainer com token sem capacidades, acesso por ACL a fixtures, negação de saída TCP (10013), bloqueio de filhos e remoção do perfil. ClamAV oficial analisou fixture benigna dentro do contexto isolado.
- Contagem total do ClamAV independente dos limites de detalhes, cobertura por resultado/limite/erro/pendência e barra expansível na interface.
- 55 testes locais Windows aprovados: API, interface, catálogo, reinício, cancelamento, exportação, manutenção, contagens de cobertura e prova AppContainer. Consultar também o CI do commit publicado.
- Serviço compilado validado em perfil isolado, com catálogo autenticado e ClamAV oficial em arquivo benigno; integridade e limites confirmados.
- Instalador local: `dist-desktop/AntiCyberVirus-Setup-0.13.0-x64.exe`.

Os executáveis ainda não têm assinatura de publicador. O worker normal não tem isolamento de rede ou AppContainer; a prova está separada em `npm run lab:sandbox`, documentada em `docs/appcontainer-lab.md`. Não há bloqueio antes da execução, serviço privilegiado do SCM, provedor AMSI ou registro como antivírus substituto na Segurança do Windows. O projeto não desativa o Defender.

## Próximas prioridades

1. Integrar o AppContainer comprovado em laboratório ao protocolo residente: launcher de produção, stdio privado com lista explícita de handles, ACLs mínimas nas cópias, atualização, cancelamento, recuperação e limpeza de perfis órfãos. Manter a prova real com ClamAV e os testes negativos como critérios de integração.
2. Ampliar a política do catálogo: arquivo histórico por período e métricas de cobertura quando o limite for atingido, sem descartar alertas pendentes automaticamente.
3. Atualizações autenticadas do próprio aplicativo, com manifesto assinado, prevenção de retrocesso e recuperação após falha.
4. Ampliar corpus benigno e medições de falso positivo, latência e cobertura. EICAR e testes funcionais não demonstram eficácia de produção.
5. Avaliar bloqueio por acesso em VM Windows/WDK, com assinatura e instalação/remoção verificadas antes de qualquer uso no endpoint principal.

## Ajustes técnicos a revisar

- Snapshots órfãos precisam de uma política de manutenção que não confunda cópias em uso por outra instância; não fazer limpeza recursiva genérica.
- Manter o worker de sondagem em `dist/test-runtime/`, separado do componente em uso.
- Atualizar versões de `package-lock.json` estruturalmente: apenas `version` e `packages[""].version`. Não substituir versões de dependências transitivas por busca e troca global.
- O bundle ESM/SEA precisa do `createRequire` do banner para módulos CommonJS internos. O smoke compilado no CI verifica esse caminho.

## Verificação

```powershell
npm ci
npm test
npm run build:exe
node scripts/smoke-compiled.mjs
```

O smoke com motor real exige runtime e definições oficiais já preparados:

```powershell
$env:ANTICYBERVIRUS_CLAMAV_ROOT = "C:\caminho\clamav-1.5.5.win.x64"
$env:ANTICYBERVIRUS_CLAMAV_DB = "C:\caminho\database"
node scripts/smoke-compiled.mjs --with-clamav
```

Os testes são sequenciais e usam arquivos descartáveis próprios. Não introduzir malware real ou desativar a proteção do Windows para validá-los.
