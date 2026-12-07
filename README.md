# AntiCyberVirus

Aplicativo desktop experimental para análise local de arquivos e limpeza revisável no Windows. Interface em português, motor estático próprio inicial e suporte opcional ao Microsoft Defender e ao ClamAV.

![Prévia visual do dashboard do AntiCyberVirus](assets/dashboard.svg)

> A imagem é uma prévia vetorial da interface, não uma captura de tela. O aplicativo está em desenvolvimento e não substitui o Microsoft Defender nem outro produto de segurança.

## Recursos

- Análise sob demanda de um arquivo, pasta ou discos internos fixos.
- Motor local com SHA-256, assinatura de teste EICAR e regras heurísticas estáticas. Os arquivos não são executados nem enviados para serviços externos.
- Integração opcional com Microsoft Defender e ClamAV; o estado do Defender pertence ao Windows.
- Revisão de arquivos sem acesso registrado há 180 dias nas áreas pessoais e temporárias do usuário. O app verifica se o Windows mantém o registro do último acesso e não usa a data de modificação como substituto.
- A limpeza exige seleção e confirmação; os itens são enviados à Lixeira do Windows e validados novamente antes da ação.
- Quarentena local revisável para detecções, com confirmação e verificação de hash.

## Executar do código-fonte

Requisitos: Windows x64, Node.js 26.9 ou mais recente e conexão com a internet para baixar dependências e inicializar as definições do ClamAV.

```powershell
npm ci
npm run desktop
```

Para gerar o executável portátil:

```powershell
npm run build:desktop
```

O executável será criado em `dist-desktop/AntiCyberVirus-0.6.2-x64.exe`. Ele é portátil, mas pode acionar avisos do Windows porque ainda não tem assinatura de código de um publicador reconhecido.

Se o arquivo do ClamAV ainda não estiver em `vendor/`, o script de pré-compilação baixa o pacote portátil oficial ClamAV 1.5.5 para Windows x64 do [Cisco Talos](https://github.com/Cisco-Talos/clamav/releases/tag/clamav-1.5.5) e valida seu SHA-256 antes de incluí-lo. O pacote tem cerca de 215 MB. Na primeira análise pelo ClamAV, o FreshClam baixa as definições oficiais. `vendor/`, `dist/` e `dist-desktop/` são ignorados pelo Git; nenhum binário compilado ou pacote de terceiros é armazenado no histórico do código.

## Limites e segurança

Este projeto é um protótipo de análise sob demanda. A assinatura fornecida serve para teste EICAR; o conjunto de regras próprias não é uma base abrangente de malware. Heurísticas podem gerar falsos positivos. `no_detection` significa somente que as fontes selecionadas não relataram uma detecção conhecida.

O AntiCyberVirus não instala driver de kernel nem oferece proteção própria em tempo real. A quarentena é básica e não possui isolamento reforçado por ACL. O último acesso do Windows pode ser desativado e pode ser atualizado por antivírus, indexadores ou outros processos, portanto não identifica exclusivamente quando uma pessoa abriu um arquivo. Se o recurso estiver desativado ou não puder ser confirmado, o app não recomenda arquivos. Revise cada candidato antes de enviá-lo à Lixeira. Consulte [como o Windows gerencia o último acesso](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/fsutil-behavior) e a [documentação de horários de arquivos](https://learn.microsoft.com/en-us/windows/win32/sysinfo/file-times).

A pesquisa de arquitetura está em [ANALYSIS.md](ANALYSIS.md) e [ENGINEERING-PLAN.md](ENGINEERING-PLAN.md). Exportações brutas de REA/Ghidra e evidências de binários de terceiros não são distribuídas neste repositório. A análise documentada é parcial e não contém o mecanismo de classificação ou as assinaturas proprietárias do Malwarebytes.

## Licença

O código original deste projeto está sob [MIT](LICENSE). O ClamAV é um projeto separado, distribuído sob sua própria licença GPL-2.0; consulte os avisos incluídos no pacote oficial.
