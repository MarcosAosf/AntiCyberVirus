# Laboratório AppContainer

Este laboratório é separado da análise normal do AntiCyberVirus. Seu launcher de prova não é distribuído com o instalador nem pode ser selecionado pela API do aplicativo. Ele prepara somente fixtures descartáveis e cria um perfil AppContainer por execução, sem capacidades de rede. A versão 0.14.0 integra outro launcher ao [fluxo padrão](appcontainer-default.md).

## Executar

Em Windows x64, com as dependências do projeto instaladas:

```powershell
npm run lab:sandbox
```

O compilador do .NET Framework existente no Windows gera o helper em `dist/test-runtime/`. Não é necessário instalar driver, alterar firewall ou conceder exceção de loopback. O teste usa apenas arquivos próprios e uma tentativa TCP para o endereço de documentação `192.0.2.1:9`, para exigir negação explícita de saída pelo sistema.

Para executar também o ClamAV oficial, informe runtime e definições já preparados:

```powershell
$env:ANTICYBERVIRUS_CLAMAV_ROOT = "C:\caminho\clamav-1.5.5.win.x64"
$env:ANTICYBERVIRUS_CLAMAV_DB = "C:\caminho\database"
npm run lab:sandbox -- --with-clamav
```

Essa opção verifica o manifesto oficial antes e depois da cópia, copia apenas os componentes do manifesto e as bases main/daily/bytecode disponíveis e compila uma variante de laboratório do worker. Nenhum download ou atualização de definições é feito por esse comando. O código de entrada/saída por fixture fica sob `SANDBOX_LAB` e não é compilado no worker distribuído.

## Evidências exigidas

- Token confirma AppContainer e zero capacidades.
- Fixture autorizada pode ser lida e a pasta de trabalho pode receber uma escrita.
- Fixture privada do host tem leitura negada; a fixture somente leitura tem escrita negada. O host confere que ambas continuam com o conteúdo original.
- Saída TCP exige `WSAEACCES` (10013). Um simples timeout de saída não aprova a prova.
- A prova de loopback tem controle positivo no host, servidor local disponível e resultado separado. No Windows, o bloqueio de loopback pode se manifestar como timeout; esse timeout é registrado e não é usado como prova da negação de saída.
- O Job Object limita memória a 2 GiB, CPU a 25% da capacidade total e impede criar processos filhos.
- O processo é criado suspenso e associado a um Job de ciclo de vida antes de ser retomado. Timeouts encerram o processo; a saída do host fecha o Job.
- O perfil é removido após os processos terminarem. A limpeza remove apenas a pasta temporária com prefixo validado. Se não puder remover o perfil, preserva a pasta e informa a falha.
- Na opção real, o worker confirma AppContainer, ClamAV 1.5.5, assinaturas carregadas e resultado sem detecção com SHA-256 igual ao da fixture benigna.

## Alcance

A prova foi executada localmente com ClamAV oficial e mais de 3,6 milhões de assinaturas. Isso verifica compatibilidade e os controles descritos; não mede eficácia contra malware nem comprova uma sandbox completa. O AppContainer comum também tem acesso a recursos de sistema compartilhados com aplicativos, conforme a política do Windows. Ele não equivale a LPAC nem a uma máquina virtual.

Na versão 0.13.0 a produção usava apenas Job Object. Na versão 0.14.0 o fluxo padrão exige AppContainer e zero capacidades. O relatório do probe de limites do laboratório continua indicando `networkIsolated: false`, pois esse probe descreve apenas os limites; a prova de rede é registrada separadamente.

A integração padrão da versão 0.14.0 cobre stdio privado e lista explícita de handles herdados, cópias de runtime/bases/snapshots, cancelamento, recarga e recuperação. Não conceder ao parser acesso às pastas pessoais originais. A documentação do fluxo padrão mantém os limites e próximos passos.

O desenho usa as APIs documentadas pela Microsoft para [iniciar AppContainer](https://learn.microsoft.com/en-us/windows/win32/secauthz/implementing-an-appcontainer), [criar seu perfil](https://learn.microsoft.com/en-us/windows/win32/api/userenv/nf-userenv-createappcontainerprofile) e [criar o processo com atributos explícitos](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessw).
