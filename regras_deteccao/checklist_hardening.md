# 🛡️ Checklist de Defesa em Camadas e Hardening (Blue Team)

Este guia reúne controles práticos de prevenção, detecção e resposta contra ameaças como **Ransomware** (`MITRE ATT&CK T1486`), **Keyloggers** (`T1056.001`) e **Exfiltração de Dados** (`T1041`).

---

## 1. Prevenção e Redução de Superfície de Ataque

- [ ] **Princípio do Menor Privilégio (PoLP):** Usuários do dia a dia não devem operar com contas administrativas (`root` ou *Local Admin*). Isso limita o alcance de scripts maliciosos e protege backups e serviços críticos.
- [ ] **Controle de Execução de Aplicações (AppLocker / WDAC):** Permitir apenas execução de binários assinados e homologados, impedindo que scripts ou executáveis desconhecidos rodem a partir de pastas temporárias (`%TEMP%`, `Downloads`, `/tmp`).
- [ ] **Gestão de Atualizações (*Patch Management*):** Manter sistemas operacionais, navegadores e bibliotecas atualizados para corrigir falhas exploradas na entrega inicial de malware.
- [ ] **Autenticação Multifator (MFA):** Exigir MFA em e-mails, VPNs, consoles de nuvem e contas administrativas. Mesmo se uma senha for capturada por um *keylogger* ou *infostealer*, o acesso é bloqueado.
- [ ] **Gerenciador de Senhas:** Evitar senhas reutilizadas entre serviços e desabilitar o armazenamento inseguro de senhas em texto simples.

---

## 2. Estratégia de Backup Resiliente (Regra 3-2-1-1-0)

Principal antídoto contra **Ransomware** para garantir continuidade do negócio sem pagar resgate:

- [ ] **3** cópias dos dados (produção + 2 backups);
- [ ] **2** tipos de mídias ou locais distintos;
- [ ] **1** cópia *off-site* (fora do ambiente principal / outra região de nuvem);
- [ ] **1** cópia **imutável ou *air-gapped*** (protegida contra exclusão ou criptografia mesmo por credenciais administrativas comprometidas);
- [ ] **0** erros nos testes periódicos de restauração (*restore* validado!).

---

## 3. Controles de Rede e Bloqueio de Exfiltração

- [ ] **Filtragem de Tráfego de Saída (*Egress Filtering*):** Bloquear no firewall conexões de saída SMTP não autorizadas (portas **`25`**, **`465`** e **`587`**) vindas de estações de trabalho comuns — apenas o servidor/relay corporativo deve enviar e-mail diretamente. Isso dificulta a exfiltração automática de logs por *keyloggers* via SMTP.
- [ ] **Segmentação de Rede:** Separar estações de usuários, servidores críticos, backups e dispositivos IoT em VLANs distintas para dificultar movimentação lateral.
- [ ] **DNS Filtering / Proxy:** Bloquear domínios recém-criados ou categorizados como maliciosos (*Command and Control — C2*).

---

## 4. Detecção, Telemetria e Resposta (SOC)

- [ ] **EDR / Antivírus com Análise Comportamental:** Detectar padrões suspeitos além de assinaturas estáticas — como abertura e modificação rápida de dezenas de arquivos, exclusão de cópias de sombra (*Volume Shadow Copies*) ou injeção de código em processos legítimos.
- [ ] **Monitoramento de Integridade de Arquivos (FIM):** Ferramentas como Wazuh, OSSEC, AIDE ou scripts dedicados (como `scripts_defensivos/monitor_integridade.py`) para alertar alterações em massa ou mudanças em diretórios críticos.
- [ ] **Telemetria Centralizada (Sysmon + SIEM):** Coletar eventos de criação de processos, conexões de rede de saída, persistência em chaves de registro (`Run`/`RunOnce`) ou agendadores (`cron`/Tarefas Agendadas) e acessos anômalos a arquivos.
- [ ] **Sandboxing:** Analisar anexos e arquivos suspeitos em ambiente isolado (máquina virtual sem acesso à rede corporativa) antes de liberá-los aos usuários.

---

## 5. Fator Humano e Conscientização

- [ ] **Treinamento Contínuo contra Phishing:** Capacitar colaboradores a identificar e-mails urgentes, remetentes falsificados, macros maliciosas e links suspeitos (`MITRE ATT&CK T1566`).
- [ ] **Proibição de Softwares Piratas / Ativadores Não Oficiais:** Principal vetor doméstico e corporativo de *infostealers*, *keyloggers* e *ransomware*.
- [ ] **Canal Rápido de Reporte:** Facilitar que o usuário comunique imediatamente qualquer clique ou comportamento estranho sem medo de punição — minutos fazem diferença na contenção.

---

## 6. Playbook Resumido de Resposta a Incidentes (Contenção Inicial)

1. **Isolar** imediatamente o host suspeito da rede (desconectar cabo/Wi-Fi ou isolar via EDR) sem desligá-lo se houver investigação forense de memória RAM.
2. **Identificar** o escopo do incidente a partir de logs (SIEM/Sysmon/FIM) e contas potencialmente expostas.
3. **Revogar sessões e redefinir credenciais** a partir de um dispositivo limpo.
4. **Restaurar** arquivos afetados apenas a partir de backups verificados e após eliminar a causa raiz da intrusão.
5. **Documentar lições aprendidas** para fortalecer regras de detecção e controles preventivos.
