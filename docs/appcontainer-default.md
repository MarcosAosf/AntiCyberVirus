# AppContainer no motor residente

A partir da versão 0.14.0 o caminho padrão do ClamAV no Windows usa AppContainer. O parser fica separado do serviço que lê os alvos e controla a interface, atualização e quarentena.

## Preparação e execução

1. O serviço verifica o runtime oficial e prepara uma pasta privada `EngineTemp/Sessions/<UUID>`.
2. O worker, componentes do manifesto e bases são copiados com conferência de conteúdo e estabilidade. O runtime copiado é verificado novamente. As bases main/daily são obrigatórias; bytecode é opcional. A preparação limita cada componente a 512 MiB e o conjunto de bases a 1 GiB.
3. O launcher cria um perfil AppContainer exclusivo. Concede acesso somente nas cópias da sessão: `run`, `Database` e `Input` para leitura, `Work` para escrita. Nenhuma ACL da pasta pessoal original ou do runtime instalado é alterada. A pasta de trabalho recebe rótulo de integridade baixo.
4. O ambiente contém apenas caminhos de sistema e de trabalho. O filho herda exclusivamente três handles de pipes através de `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`; o Job e o handle do serviço não são herdados.
5. O parser é criado suspenso, recebe o Job de ciclo de vida e então é retomado. Ele próprio verifica AppContainer, zero capacidades e pipes, e aplica os limites de 2 GiB, 25% da CPU total, prioridade abaixo do normal e um processo ativo.
6. O serviço só aceita `ready` com `mode: appcontainer`, `appContainer: true`, `capabilities: 0` e limites válidos. Não há fallback automático para parser sem isolamento.
7. Cada arquivo é copiado para `Input`, com limite de 100 MiB e SHA-256 conferido. O parser aceita somente caminhos dessa pasta, bloqueia escrita concorrente durante a leitura e devolve a identidade do conteúdo.

O runtime, bases e snapshots não podem ser escritos pelo parser. AppContainer comum também permite determinados recursos compartilhados do Windows; a política não equivale a LPAC, máquina virtual ou autoproteção contra código com os mesmos privilégios do serviço.

Na versão 0.15, o planejamento verifica espaço disponível antes de copiar componentes: soma das cópias mais 100 MiB de entrada, 256 MiB de expansão e 64 MiB de margem. Falha de consulta impede a preparação. Essa checagem não implementa quota nem garante espaço contra consumo concorrente. Componentes que mudam de tamanho após o planejamento são recusados.

A API de proteção expõe a preparação por fase e progresso das cópias verificadas. Somente essa fase informa percentual; verificação do runtime e carga do motor permanecem indeterminadas. Encerrar durante descoberta, verificação ou espera por limpeza invalida o início pendente antes de permitir outro processo.

## Encerramento e recuperação

O launcher observa um handle do processo do serviço. Confere PID e data de criação antes de iniciar o filho, e o handle continua identificando o mesmo processo mesmo se o PID for reutilizado. Se o serviço encerra, o parser é terminado. Se o launcher é encerrado abruptamente, o fechamento de seu Job termina o filho.

O serviço aguarda o encerramento dos pipes antes de pedir remoção do perfil e da sessão. Cancelamento, recarga de definições e recuperação após falha usam uma sessão nova. O launcher de manutenção recusa remover perfil com guardian ainda ativo.

Na preparação seguinte, a manutenção limitada inspeciona apenas diretórios reconhecidos da pasta `Sessions`. Exige descritor válido e serviço anterior encerrado, ou PID comprovadamente reutilizado. Perfis ativos e falhas de inspeção são preservados. A remoção recursiva revalida o alvo resolvido; junctions internas são removidas como links, preservando o destino. Cópias legadas anteriores a esse formato não são removidas por essa rotina.

Se a limpeza de um perfil falha, o diretório permanece com os metadados para recuperação e o painel informa o problema. Os dados de sessão são descartáveis e não substituem a quarentena.

## Atualizações

FreshClam permanece no serviço, fora do parser, para atualizar as bases. A mudança no inventário das definições recarrega o motor usando cópias novas. O parser não recebe capacidade de rede para atualizar a si mesmo.

Ao abrir o desktop, a versão do backend é conferida com a resposta autenticada. Um backend antigo ocioso é encerrado pela API e substituído. Se houver operação ativa, a troca é recusada, preservando o trabalho; conclua a operação e reabra o desktop. Feche uma interface antiga pela bandeja antes de iniciar a nova versão.

## Validação

```powershell
npm test
npm run build:exe
node scripts/smoke-compiled.mjs
```

O teste automático usa um worker benigno de integração, compilado separadamente e excluído do instalador. Ele exercita o launcher real, token, permissões, pipes, ambiente, recarga, cancelamento, queda do parser, encerramento abrupto do serviço e recuperação de sessões.

Com runtime e definições oficiais já preparados:

```powershell
$env:ANTICYBERVIRUS_CLAMAV_ROOT = "C:\caminho\clamav-1.5.5.win.x64"
$env:ANTICYBERVIRUS_CLAMAV_DB = "C:\caminho\database"
npm run smoke:appcontainer
node scripts/smoke-compiled.mjs --with-clamav
npm run smoke:installer
```

Esses comandos analisam arquivo benigno. Testes funcionais não medem eficácia contra malware. A distribuição continua sem assinatura de publicador; ainda faltam bloqueio antes da execução, serviço privilegiado, atualização autenticada do aplicativo e validação independente de eficácia.

O smoke do instalador verifica o NSIS, extrai seu payload, confere os componentes compilados e o ZIP oficial e executa o desktop e serviço extraídos em perfil isolado. Não registra a instalação nem altera atalhos ou a instalação existente. A análise exige confirmação de AppContainer e integridade do ClamAV; o encerramento confere a limpeza das sessões.

As APIs seguem a documentação da Microsoft para [AppContainer](https://learn.microsoft.com/en-us/windows/win32/secauthz/implementing-an-appcontainer) e [lista explícita de atributos e handles](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute).
