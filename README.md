# AntiCyberVirus

Aplicativo desktop experimental para análise local de arquivos e limpeza revisável no Windows. Interface em português, motor estático próprio inicial e suporte opcional ao Microsoft Defender e ao ClamAV.

![Prévia visual do dashboard do AntiCyberVirus](assets/dashboard.svg)

> A imagem é uma prévia vetorial da interface, não uma captura de tela. O aplicativo está em desenvolvimento e não substitui o Microsoft Defender nem outro produto de segurança.

## Recursos

- Análise sob demanda de um arquivo, pasta ou discos internos fixos.
- Perfil de análise rápida em Downloads, Área de Trabalho, TEMP e pastas de inicialização, limitado a executáveis, scripts, instaladores, documentos com macro e arquivos compactados. A varredura completa de discos continua disponível separadamente.
- Motor próprio com até três leituras de arquivo simultâneas. Defender e ClamAV são optativos por análise, pois percorrem o alvo novamente.
- Indicador circular de progresso: percentual exato após a contagem de arquivos; etapas de descoberta e motores externos mostram estado animado quando não há percentual disponível.
- Motor local com SHA-256, assinatura de teste EICAR e regras heurísticas estáticas. Indicadores fracos, como entropia alta e marcador de empacotador, são apenas informativos; textos de PowerShell são avaliados como suspeitos somente em tipos de script. Os arquivos não são executados nem enviados para serviços externos.
- Integração opcional com Microsoft Defender e ClamAV; o estado do Defender pertence ao Windows.
- Revisão de arquivos modificados há pelo menos 180 dias, somente quando a data pertence ao ano corrente; datas antigas inválidas como 1979 são ignoradas. Pastas vazias seguem o mesmo critério.
- Botão de otimização de temporários: analisa a pasta TEMP do usuário, filtra itens com pelo menos 7 dias e pede confirmação antes de enviá-los à Lixeira, com progresso na interface.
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

O executável será criado em `dist-desktop/AntiCyberVirus-0.7.3-x64.exe`. Ele é portátil, mas pode acionar avisos do Windows porque ainda não tem assinatura de código de um publicador reconhecido.

Se o arquivo do ClamAV ainda não estiver em `vendor/`, o script de pré-compilação baixa o pacote portátil oficial ClamAV 1.5.5 para Windows x64 do [Cisco Talos](https://github.com/Cisco-Talos/clamav/releases/tag/clamav-1.5.5) e valida seu SHA-256 antes de incluí-lo. O pacote tem cerca de 215 MB. Na primeira análise pelo ClamAV, o FreshClam baixa as definições oficiais. `vendor/`, `dist/` e `dist-desktop/` são ignorados pelo Git; nenhum binário compilado ou pacote de terceiros é armazenado no histórico do código.

## Limites e segurança

Este projeto é um protótipo de análise sob demanda. A assinatura fornecida serve para teste EICAR; o conjunto de regras próprias não é uma base abrangente de malware. Heurísticas podem gerar falsos positivos. `no_detection` significa somente que as fontes selecionadas não relataram uma detecção conhecida.

O AntiCyberVirus não instala driver de kernel nem oferece proteção própria em tempo real. A quarentena é básica e não possui isolamento reforçado por ACL. As ações de Registro, serviços, hibernação, boot, Prefetch, logs e Lixeira do `otimização.bat` não são executadas pelo botão de limpeza: podem alterar preferências do Windows, exigir elevação ou apagar dados sem recuperação. O app faz apenas a limpeza revisável de arquivos e temporários descrita acima.

A pesquisa de arquitetura está em [ANALYSIS.md](ANALYSIS.md) e [ENGINEERING-PLAN.md](ENGINEERING-PLAN.md). Exportações brutas de REA/Ghidra e evidências de binários de terceiros não são distribuídas neste repositório. A análise documentada é parcial e não contém o mecanismo de classificação ou as assinaturas proprietárias do Malwarebytes.

## Licença

O código original deste projeto está sob [MIT](LICENSE). O ClamAV é um projeto separado, distribuído sob sua própria licença GPL-2.0; consulte os avisos incluídos no pacote oficial.
