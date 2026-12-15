# Ponto de retomada — 0.11.0

Atualizado em 14/12/2026.

## Entregue e validado

- Processo residente por usuário, bandeja, reconexão da interface e recuperação supervisionada.
- ClamAV oficial 1.5.5 em worker persistente, com canais privados de entrada/saída.
- Manifesto de 33 componentes oficiais; arquivos alterados, links e componentes extras impedem execução.
- Cópias privadas verificadas por SHA-256 e comparação da identidade no resultado.
- Job Object Windows: 2 GiB, 25% da CPU total, prioridade abaixo do normal e criação de processos filhos impedida.
- Fila e inventário preservados; recuperação repete somente análises de leitura.
- Encerramento protegido durante limpeza, quarentena e restauração; identificação de processo considera reutilização de PID.
- 40 testes locais Windows aprovados, instalação limpa das dependências e smoke do serviço compilado com ClamAV oficial.
- Instalador local: `dist-desktop/AntiCyberVirus-Setup-0.11.0-x64.exe`.

Os executáveis ainda não têm assinatura de publicador. O worker não tem isolamento de rede ou AppContainer. Não há bloqueio antes da execução, serviço privilegiado do SCM, provedor AMSI ou registro como antivírus substituto na Segurança do Windows. O projeto não desativa o Defender.

## Próximas prioridades

1. AppContainer em laboratório: leitura apenas de runtime/definições/cópias autorizadas, escrita apenas no diretório de trabalho e nenhuma capacidade de rede. Verificar leitura, escrita e conexão negadas antes de integrar ao fluxo padrão.
2. Catálogo persistente de ameaças independente do histórico de 60 operações, com estados de revisão, quarentena, restauração e ciência do usuário.
3. Atualizações autenticadas do próprio aplicativo, com manifesto assinado, prevenção de retrocesso e recuperação após falha.
4. Ampliar corpus benigno e medições de falso positivo, latência e cobertura. EICAR e testes funcionais não demonstram eficácia de produção.
5. Avaliar bloqueio por acesso em VM Windows/WDK, com assinatura e instalação/remoção verificadas antes de qualquer uso no endpoint principal.

## Ajustes técnicos a revisar

- Cancelar durante a preparação inicial do motor não deve consumir o limite destinado a falhas repetidas.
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
