# Pesquisa defensiva: Malwarebytes e VirusTotal

## Ferramenta de análise

O MCP ativo é `rea-agents` 7.0.0. O `package.json` da instalação e o checkout solicitado declaram a mesma origem GitHub, `morluto/rea`, e o mesmo nome de pacote; por isso a sessão já usa o projeto pedido. O checkout auditado está fixado no commit `c6b1cd7c0b5f43895075ec04720186d8bc73766f`.

## Malwarebytes

Após o usuário baixar/instalar o produto, foi possível confirmar a instalação real em `C:\Program Files\Malwarebytes\Anti-Malware`. `MBAMService` estava em execução. A assinatura Authenticode dos dez componentes abaixo retornou `Valid` (signatário Malwarebytes); isso confirma a assinatura no host, não certifica a segurança global do produto.

| Componente | Versão observada | Papel indicado pelo nome/metadata |
|---|---:|---|
| `Malwarebytes.dll` | 5.8.2.1945 | assembly .NET da interface e serviços da aplicação |
| `MBAMService.exe` | 3.2.0.1574 | serviço Windows principal observado |
| `ScanControllerImpl.dll` | 3.3.0.1759 | controlador nativo de varredura |
| `mbae.sys` | 1.13.4.477 | driver associado a anti-exploit |
| `mbamelam.sys` | 3.1.0.77 | driver do produto |
| `sdk\\farflt11.sys` | 3.2.0.661 | driver de filtro de sistema de arquivos |
| `sdk\\mbam.sys` | 3.2.0.347 | driver do produto |
| `sdk\\mbamchameleon.sys` | 3.2.0.586 | driver do produto |
| `sdk\\MBAMSwissArmy.sys` | 4.4.0.245 | driver/utilitário do produto |
| `sdk\\mwac.sys` | 1.1.0.245 | driver do componente Web Access Control |

O bootstrapper `MBsetup.exe` também foi analisado anteriormente, sem execução. Seu SHA-256 é `d1489843c59ca290bf66deeaf1a67c53f33423261ebe2dba88023114779da967`; tamanho 2.907.216 bytes; imagem PE32/x86; Authenticode `Valid`, Malwarebytes Inc.

REA examinou as tabelas PE sem executar o arquivo:

- 158 imports diretos de `KERNEL32.dll` e imports adiados em 17 bibliotecas, incluindo `WINHTTP`, `ADVAPI32`, `CRYPT32` e `WINTRUST`.
- 260 entradas de recursos, principalmente recursos de interface e imagens.
- Nenhum callback TLS listado.
- A configuração PE marca `IMAGE_GUARD_CF_INSTRUMENTED`; isso é uma indicação do cabeçalho, não validação das instruções CFG.
- A tabela de certificado Authenticode ocupa 52.816 bytes no final do arquivo.

REA confirmou que `Malwarebytes.dll` é assembly gerenciado .NET x64, versão 5.8.2.1945, MVID `c1625ef5-c72b-4940-97e2-258c0fc288ee`, SHA-256 `26a99d00bf4256cc81f47c6a240e0c180c56cad59f04391417db9a6eeabf627f`. A metadata completa contém 1.569 tipos e 12.171 métodos. Uma análise direcionada de cinco tipos (varredura, progresso, quarentena, lista de permissões e proteção em tempo real) cobriu 98 campos, 169 métodos, 860 referências/call edges, 453 acessos a campos e 141 strings, sem carregar ou executar o assembly.

Os métodos observados mostram a arquitetura de alto nível: a interface delega a varredura a `IScanService`, acompanha estados/fases/progresso e eventos de detecção, enquanto `QuarantinedItemsViewModel` usa `ICleanService` para operações de restauração/remoção. A tela de proteção em tempo real consome `IRTPService`, `IAEService`, `IARWService` e `IMWACService`; a lista de exclusões encaminha regras separadas a esses serviços e ao scanner. Isso descreve contratos e fluxos da interface, não o classificador/detector interno nem a implementação dos drivers.

REA identificou `MBAMService.exe` e `ScanControllerImpl.dll` como PE nativos x64. Ghidra 12.2 e JDK 25 portáteis foram baixados de fontes oficiais e verificados por SHA-256. A análise nativa foi executada pelo CLI REA com ambiente temporário. O `config.toml` do Codex também foi configurado para o provider Ghidra; a sessão MCP que já estava em execução não recebe novas variáveis até ser reiniciada. Não foi iniciada varredura no endpoint nem alteradas configurações de segurança.

Com Ghidra 12.2 via CLI do REA e importação PE x64, `MBAMService.exe` gerou inventário de 31.647 procedimentos (SHA-256 `69b7d7e9556d0a57d6849f24971f8ab41f3126070695a77e184a23cb85d6c760`). A lista mostra APIs de gerenciamento de serviço Windows, manipulação de arquivos, sockets, criptografia e verificação de confiança/catálogos. A entrada descompilada chama apenas o inicializador do runtime C; muitos procedimentos específicos permanecem sem nome legível, então esta passagem não conecta o serviço principal ao classificador. A primeira importação esgotou o heap padrão de 2 GB; a repetição com heap de 4 GB completou.

`ScanControllerImpl.dll` gerou inventário de 15.689 procedimentos (SHA-256 `530cdd0c7f57deca25e941b9af0d5d21df4f4dc0a98ef60db1a38701686f7fee`). Símbolos exportados confirmam métodos `CreateScanner`, `StartScan`, `PauseScan`, `ResumeScan`, `CancelScan`, obtenção de resultados/estado/tempo, callbacks de progresso e ameaça, agendamento e exclusões. Os parâmetros declaram varreduras de sistema de arquivos, memória, registro, inicialização, rootkits e arquivos compactados; opções incluem auto-limpeza, checagem de atualizações, caminhos de rede, limite de tamanho, número de threads e os termos proprietários `Shuriken`, `AME`, `DDSIG` e `MalwareAIBehavior`. A rotina pública `Scan` descompilada é um wrapper fino que valida um objeto global e chama um método virtual do controlador. Isso sugere delegação para outro componente; o classificador não aparece nesta rotina. São nomes e fluxos observados, não prova sobre a semântica de cada classificador.

### Interfaces exportadas do controlador de varredura

Na sessão Ghidra/MCP após reinício, `ScanControllerImpl.dll` foi aberto com o provider Ghidra 12.2 e o hash foi novamente confirmado como `530cdd0c7f57deca25e941b9af0d5d21df4f4dc0a98ef60db1a387016f7fee`. A análise dos wrappers exportados mostrou o mesmo padrão estrutural: validação do objeto global `DAT_1806ac480`, chamada indireta pela tabela virtual desse objeto e conversão do retorno em sucesso/falha em vários métodos.

| Export | Offset virtual observado | Evidência resumida |
|---|---:|---|
| `CreateScanner` | `+0x118` | Encaminha um argumento; o pseudocódigo mostra retorno do método virtual. |
| `Scan` | `+0x130` | Encaminha quatro argumentos; retorno booleano normalizado. |
| `StartScan` | `+0x138` | Encaminha quatro argumentos; destino indireto não resolvido. |
| `PauseScan` / `ResumeScan` | `+0x140` / `+0x148` | Encaminha um argumento por operação. |
| `CancelScan` | `+0x150` | Encaminha um argumento por operação. |
| `GetScanResults` | `+0x158` | Encaminha dois argumentos; destino indireto não resolvido. |
| `GetScanState` | `+0x178` | Encaminha dois argumentos. |
| `SetThreatDetectedCallback` / `SetScanProgressCallback` | `+0x180` / `+0x188` | Encaminha callback e contexto ao objeto. |
| `SetScanStateChangedCallback` | `+0x198` | Encaminha callback e contexto ao objeto. |
| `GetThreatDetails` | `+0x1b8` | Wrapper com vários parâmetros; destino indireto não resolvido. |

Essa tabela descreve somente o despacho estático da interface nativa. Os alvos são chamadas computadas sem referência de destino no Ghidra; portanto não revela o código de detecção, conteúdo de regras, semântica dos resultados, nem se uma função é efetivamente chamada em execução. O inventário também mostrou setters adicionais de callbacks de log/licença e getters de opções de varredura. Isso confirma uma API relativamente rica para controlar a varredura, acompanhar progresso/estado e consumir detecções, mas não a implementação do motor.

Evidence REA/Ghidra adicional desta sessão: `Scan` `ev_82690236452b0a19604697b71e0c92d22948e152a0758cf023bddfe965966978`; `CreateScanner` `ev_cbd2723ecbc6e6dce431481b3e4ac1ccea5d53f4a901f85f20b65ce3403b9961`; `StartScan` `ev_2bf50742ec52ad2bc023cb914ef84a954f99b144d7ac9551aaf5f09bc76817ee`; `PauseScan` `ev_22c2f2431b4260e78ec78d0c61251d56096ef6ed926d864e39635e3211784064`; `ResumeScan` `ev_dbba1c9bc489e86289982508fb6159dc58cb4076f623098448501170fc48d455`; `CancelScan` `ev_1f358cee97d44dc43d0df47df5a28b49457d5c9fa7b7a679365f259e6dd8c88e`; `GetScanResults` `ev_65e9af1548283bda183bee000a992502d6aa7bfa7484724880d93633066e4aa4`; callbacks de ameaça/progresso/estado `ev_9c081db0680bfdf5b7ea24373200f7f6dbcb22fa99ef01a1bbaca3b89d9e2800`, `ev_b42adf1d8504a18a6e5de42c1be6ae48a48abef6bed5c6177e20a0ec34d37c0e`, `ev_e138bd18556f2b84e965e0e8b87204664eb48dc12d374209b63d17f16e6c6746`; detalhes de ameaça `ev_831436c53c0e69a7041c4ccb838c923b0c09458fd233878f2c7741cc95d0ba61`; resolução da chamada de `Scan` `ev_b024e307b3be628c8f8b0c63cddc5c270759242aea2080a7ec917bb97c0e899f` (resultado: sem destino estático).

### Drivers de kernel

Os imports do `sdk\\mbam.sys` (SHA-256 `786b682f8d6a51194f1e8fb9652109011f16e0ed284047c3abaeec0b41d8a10b`) incluem Filter Manager, portas de comunicação, hashing/verificação criptográfica, leitura/escrita e callbacks de processo/imagem. Ghidra confirmou que sua inicialização chama `FltRegisterFilter`, cria uma porta protegida de comunicação e chama `FltStartFiltering`; em seguida registra `PsSetCreateProcessNotifyRoutineEx` e `PsSetLoadImageNotifyRoutine`. O callback de imagem guarda caminho/estado e agenda `FltQueueGenericWorkItem`; o worker chama uma rotina que processa os dados do evento. O callback de processo consulta contexto de volume/arquivo, mantém registros por processo e comunica alterações. Isso mostra um desenho assíncrono de telemetria/enforcement em kernel e fronteira com user mode, não revela por si só a regra que classifica um arquivo como malware.

Os imports de `sdk\\mwac.sys` mostram integração extensa com Windows Filtering Platform e NDIS: classificação e callouts, operações de fluxo, filas de pacotes e injeção de tráfego. O início do driver consulta o estado do Base Filtering Engine; quando ativo, inicializa componentes WFP, e, quando não está, registra um callback para mudança de estado. Uma rotina de setup abre a sessão WFP `MWAC Session`, gera GUIDs para componentes e cria handle de redirecionamento. Ela também converte os literais `127.42.0.0` e `2001:db8:3BD3:A5F6:4759:724D:2A7F:0`; são endereços de loopback/documentação e o propósito deles nessa rotina ainda não foi resolvido. O papel de filtragem web/rede é coerente com o nome e com as APIs; quais tráfegos são bloqueados ainda exige análise dos callbacks de classificação e configuração.

`sdk\\mbamchameleon.sys` importa criação/registro de providers, sublayers, callouts e filters WFP, além de callbacks de processo, thread, imagem e registro. `mbae.sys` importa callbacks de processo/imagem e BCrypt. `farflt11.sys` importa callbacks de processo/thread/imagem/registro, impersonação/token e operações de arquivo. `MBAMSwissArmy.sys` acessa IRPs, arquivos/dispositivos e BCrypt. Os imports descrevem superfícies possíveis; ainda não foram descompilados seus fluxos completos. Os arquivos `.sys` não são copiados nem executados pelo AntiCyberVirus.

No fluxo de inicialização descompilado de `mbamchameleon.sys`, o driver cria um dispositivo com ACL explícita, o link `\\DosDevices\\mbamchameleon`, registra dispatch/shutdown/PnP e se inscreve em mudanças do BFE. Rotinas internas configuram o restante. Isso é compatível com um componente de controle do sistema e participação WFP; sem os callbacks de classificação e IOCTLs, não se pode afirmar quais ações são efetivamente bloqueadas.

Foram analisados artefatos do serviço, controlador e drivers com REA/Ghidra para compreender a arquitetura em alto nível. Exportações brutas e pseudocódigos de binários de terceiros foram mantidos fora da publicação deste repositório; não são código-fonte original e não foram incorporados ao AntiCyberVirus.

Isso é uma engenharia reversa parcial e estática, não uma auditoria completa. Permanecem sem análise detalhada os classificadores do scanner, regras/assinaturas e atualização, o protocolo completo de comunicação entre componentes, as rotinas de classificação WFP, os demais drivers, e comportamento em execução. A análise não prova que o produto é seguro e não revela todas as técnicas de detecção. O VirusTotal é serviço/API, não um binário local que possa ser desmontado.

REA Evidence IDs: imports `ev_e1b2bb9e118fba9c847f61501f4c7173a1d91b20b1f1753461caadc8dcd1a2b7`; certificado `ev_b70b7d03627d11cf6ea0346a3037963a8cfa4d7bf7798c131bf67ed8b14acff7`; TLS/load config `ev_e3c9a419ebf6a97b2d1c486602a777cf8c4034c49bc8089313ca190aa89bd6be`; recursos `ev_5013b315b7cabe7b530caa9566ccc981ab5ffe72179e8c1ac8e9684240b42f19`; overlay `ev_7eeb1dedc8669162b60ad3d9de466af2edcdb7cc75adff6b0d734ade12ece8c3`.

REA Evidence IDs instalados: assembly metadata/seleção de membros `ev_1eb92870440a6be369ce107c7662d059a330118b5cb2962ca9775fa9f2c8636b`; visão de tipos `ev_567c084686e4160387841471951efbc892b75bdb0f4376c86063f2f241aed8d1`; classificação/arquitetura e importações do serviço/controlador constam nos registros desta sessão REA.

## VirusTotal

VirusTotal é um agregador de resultados de muitos motores e ferramentas; não é um único mecanismo antivírus para desmontar. A API v3 permite consultar o objeto de arquivo por SHA-256. Submissões convencionais podem compartilhar conteúdo com parceiros e clientes; AntiCyberVirus não implementa upload de arquivos.

## Decisões do AntiCyberVirus

- Consulta o VirusTotal apenas pelo SHA-256, de forma opcional e iniciada pelo usuário.
- Usa Microsoft Defender para varreduras personalizadas sem remediação quando solicitado.
- Pode chamar um `clamscan` instalado pelo usuário; não incorpora nem instala ClamAV.
- Mantém a assinatura EICAR de demonstração, que não constitui base de malware de produção.
- Não instala drivers, altera arquivos, faz quarentena nem promete proteção própria em tempo real. O status de proteção em tempo real mostrado na interface é do Microsoft Defender.

## AntiCyberVirus 0.2.0 — motor próprio e executável

O MVP agora inclui um motor estático próprio de user mode. Ele calcula SHA-256 do arquivo inteiro e aplica a base local (inicialmente contém somente o SHA-256 de teste EICAR). A inspeção heurística não executa conteúdo: identifica cabeçalhos/seções PE e combinações de strings/APIs para sinais como alta entropia, injeção de processos, criptografia junto com operações em lote de arquivos e scripts com padrões de download/execução. Os sinais são explicados no resultado e classificados como suspeitos, não como confirmação automática de malware. A amostra heurística limita-se aos primeiros 16 MiB; o hash cobre o arquivo todo. Arquivos maiores recebem resultado de cobertura parcial.

O servidor continua escutando apenas em `127.0.0.1`, com porta aleatória e token temporário. A compilação com Node 26 SEA incorpora bundle de código, arquivos da interface e banco de assinaturas no `.exe`. O artefato produzido foi aberto no REA sem execução: PE32+ x64, 99.977.544 bytes, SHA-256 `d86379f2607b0b5d2926ac023d449387f976af41ea095e63fdb0f26f348f448e`. O inventário PE contém a resource `NODE_SEA_BLOB`, além dos recursos esperados do executável Node. Imports observados incluem `KERNEL32.dll`, `WS2_32.dll`, `ADVAPI32.dll`, `CRYPT32.dll`, `bcrypt.dll` e `dbghelp.dll`, coerentes com o runtime Node e suas capacidades; imports não provam que o código do AntiCyberVirus use cada API.

No cabeçalho PE, ASLR (`dynamic_base`), high-entropy VA e DEP (`nx_compat`) aparecem habilitados. CFG aparece desabilitado. Há diretório de certificado no PE, mas `Get-AuthenticodeSignature` reportou o executável como não assinado; presença de tabela não valida assinatura. O `.exe` não foi assinado por certificado de publicação confiável. O build não verificou eficácia de detecção e não foi testado com amostras maliciosas.

Evidence: imports `ev_50f2d945aaa01f9a5a49d0eda22c473b5f700087b61eae363a0c68467eb842a8`; recursos PE/`NODE_SEA_BLOB` `ev_755f9867428bdb2f994c73c9903cabb4a3176afb020970b33b8ee67de8d8ff81`; mitigations do PE `ev_d84789b53db1d9d5cc457eb748f30e41ae0e9a76bd3570497b342d78f8cb05fa`.

O bundle bruto REA desta análise não está incluído na versão pública do repositório.

O motor é uma primeira versão transparente, com cobertura pequena e probabilidade de falsos positivos. Não fornece atualização autenticada de assinaturas, análise comportamental, reputação própria, quarentena, bloqueio de execução nem proteção em tempo real. Um resultado sem detecção é inconclusivo e não deve substituir o Defender ou outro produto de segurança estabelecido.

Fontes: [REA solicitado](https://github.com/morluto/rea), [VirusTotal: como funciona](https://docs.virustotal.com/docs/how-it-works), [VirusTotal API v3](https://docs.virustotal.com/reference/getting-started), [ClamAV no Windows](https://docs.clamav.net/faq/faq-win32.html), [Microsoft Defender MpCmdRun](https://learn.microsoft.com/en-us/defender-endpoint/command-line-arguments-microsoft-defender-antivirus).
