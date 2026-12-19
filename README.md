# 🛡️ Análise de Ameaças (Ransomware e Keylogger) e Defesa Prática com Monitor de Integridade em Python

> **⚠️ Aviso Ético e Escopo Defensivo:** Este projeto integra o desafio final do **Bootcamp Santander Cibersegurança (DIO)** e segue uma abordagem **100% defensiva e educacional (Blue Team)**. Nenhum código malicioso, ransomware ou keylogger funcional é disponibilizado neste repositório. O foco é compreender conceitualmente como essas ameaças operam e implementar **detecção e prevenção prática** com Python.

---

## 🎯 Objetivos do Projeto

* Analisar o ciclo de funcionamento conceitual de **Ransomware** e **Keyloggers** mapeado ao framework **MITRE ATT&CK**.
* Identificar as brechas técnicas e humanas frequentemente exploradas na entrega e persistência dessas ameaças.
* Implementar em Python um **Monitor de Integridade de Arquivos (FIM — *File Integrity Monitor*)** baseado em hashes **SHA-256** capaz de detectar alterações indevidas e alertar sobre **modificação em massa** (indicador comportamental clássico de ransomware).
* Consolidar um guia prático de defesa em camadas e *hardening* voltado para ambientes corporativos e estudo de SOC.

---

## 🔍 Análise Conceitual das Ameaças (Mapeamento MITRE ATT&CK)

| Ameaça / Etapa | Técnica MITRE ATT&CK | Como opera conceitualmente | Impacto / Indicadores de Comprometimento (IoCs) |
| :--- | :--- | :--- | :--- |
| **Entrega Inicial (*Phishing*)** | `T1566` — *Phishing* | Engenharia social por e-mail, anexos maliciosos, links falsos ou programas não oficiais/piratas. | Execução de binários a partir de `Downloads`/`%TEMP%` ou macros em documentos de escritório. |
| **Ransomware** | `T1486` — *Data Encrypted for Impact* | Percorre diretórios do sistema, modifica/criptografa arquivos do usuário em lote e apresenta instrução de resgate. | Impacto severo na **Disponibilidade** (e frequentemente na **Confidencialidade** em dupla extorsão). Alta taxa de leitura/escrita em disco e alteração simultânea de vários hashes. |
| **Keylogger** | `T1056.001` — *Keylogging* | Captura eventos de teclado no sistema operacional e armazena credenciais ou dados sensíveis localmente. | Impacto na **Confidencialidade**. Uso de ganchos de teclado (*hooks*), criação de arquivos ocultos de log e persistência no boot. |
| **Exfiltração de Dados** | `T1041` — *Exfiltration Over C2 Channel* (e abuso de protocolos como SMTP) | Envia automaticamente os dados capturados para servidores externos (ex.: via SMTP em portas `25`/`465`/`587` ou HTTP/S). | Conexões de saída inesperadas vindas de processos não autorizados em estações de trabalho. |

---

## 📁 Estrutura do Repositório

```text
projeto-defesa-malwares/
├── README.md
├── arquivos_monitorados/
│   ├── documento_financeiro.txt     # Arquivo fictício benigno para teste do FIM
│   └── relatorio_clientes.txt       # Arquivo fictício benigno para teste do FIM
├── images/
│   ├── 01_execucao_fim_baseline_sha256.jpg  # Evidência de execução do baseline SHA-256
│   ├── 02_validacao_integridade_ok.png      # Evidência da verificação com arquivos íntegros
│   └── 03_alerta_modificacao_hash_sha256.jpg # Evidência de alerta por divergência de hash SHA-256
├── scripts_defensivos/
│   └── monitor_integridade.py       # Monitor de Integridade de Arquivos (SHA-256)
└── regras_deteccao/
    └── checklist_hardening.md       # Guia de defesa em camadas e resposta a incidentes
```

---

## 🐍 Defesa Prática: Monitor de Integridade de Arquivos (`monitor_integridade.py`)

Como alternativa defensiva para o laboratório em Python, foi desenvolvido um **FIM (*File Integrity Monitor*)** utilizando apenas a biblioteca padrão do Python 3 (`argparse`, `datetime`, `hashlib`, `json` e `pathlib`).

### O que o script faz:
1. **`--init` (Criação da Linha de Base):** Calcula o hash **SHA-256** e o tamanho em bytes de todos os arquivos do diretório monitorado e grava uma *baseline* confiável em formato JSON (`baseline_hashes.json`).
2. **`--check` (Verificação e Alerta):** Compara o estado atual do diretório com a *baseline* e classifica:
   * Arquivos **modificados** (divergência de hash SHA-256);
   * Arquivos **removidos**;
   * Arquivos **adicionados**.
3. **Alerta Crítico de Modificação em Massa:** Caso **2 ou mais arquivos** tenham sido modificados ou removidos simultaneamente desde a última verificação, o script emite um alerta **`[CRÍTICO]`**, simulando uma regra comportamental de detecção precoce de atividade destrutiva (como ransomware).

### Como testar localmente (100% seguro)

1. **Gerar a linha de base (baseline) inicial:**
   ```bash
   python scripts_defensivos/monitor_integridade.py --init
   ```

   ![Inicialização da baseline SHA-256 com monitor_integridade.py](images/01_execucao_fim_baseline_sha256.jpg)

2. **Validar integridade (sem alterações):**
   ```bash
   python scripts_defensivos/monitor_integridade.py --check
   ```
   *(Retorna `[OK] Nenhuma alteração detectada. Todos os arquivos estão íntegros!`)*

   ![Verificação de integridade sem alterações detectadas](images/02_validacao_integridade_ok.png)

3. **Simular alteração indevida (teste benigno):**
   * Edite manualmente o texto de ambos os arquivos dentro de `arquivos_monitorados/` (ou adicione um arquivo `.txt` fictício) e execute novamente:
   ```bash
   python scripts_defensivos/monitor_integridade.py --check
   ```
   * Ao alterar **1 arquivo**, o script acusa divergência exata de hash SHA-256 (`[ALERTA] Arquivos MODIFICADOS`):

   ![Alerta de modificação de arquivo e divergência de hash SHA-256](images/03_alerta_modificacao_hash_sha256.jpg)

   * Ao alterar **2 ou mais arquivos** simultaneamente, o script dispara também o **`[CRÍTICO] ALERTA DE MODIFICAÇÃO EM MASSA!`** com a recomendação de contenção.

*(No Linux/macOS, utilize `python3` caso necessário. Também é possível informar outros diretórios com `--dir <pasta>` e outro arquivo de referência com `--baseline <arquivo.json>`.)*

---

## 🛡️ Resumo das Camadas de Defesa

Os controles completos e o playbook de contenção estão documentados em [`regras_deteccao/checklist_hardening.md`](regras_deteccao/checklist_hardening.md). Em síntese:

* **Contra Ransomware:** Backup **3-2-1-1-0** com cópia imutável/offline, menor privilégio, atualização contínua, EDR comportamental e monitoramento de integridade (FIM).
* **Contra Keyloggers e Exfiltração:** Bloqueio de saída SMTP não autorizada (`25`/`465`/`587`) no firewall, MFA (que reduz o impacto de senhas capturadas), controle de execução de binários (AppLocker/WDAC), *sandboxing* e monitoramento via Sysmon/SIEM.
* **Fator Humano:** Conscientização contínua contra *phishing*, não utilização de softwares piratas/ativadores não oficiais e canal ágil de reporte de incidentes.

---

## 💡 Reflexão de Aprendizado

Desenvolver este trabalho sob a perspectiva de **Blue Team** reforçou um ponto central da cibersegurança moderna: **a segurança não depende apenas de bloquear um único arquivo malicioso, mas de construir defesa em camadas**. Enquanto ameaças como ransomware e keyloggers exploram falhas humanas (*phishing*), privilégios excessivos e ausência de monitoramento, a combinação de **visibilidade (logs + FIM com SHA-256)**, **controles técnicos (firewall de saída + MFA + menor privilégio)** e **resiliência (backup imutável testado)** reduz drasticamente o impacto real de qualquer incidente.

---

## 📚 Referências

* [Python — Documentação Oficial (`hashlib`, `argparse`, `pathlib`)](https://docs.python.org/3/)
* [MITRE ATT&CK — Enterprise Matrix](https://attack.mitre.org/)
* [CISA — StopRansomware Guide](https://www.cisa.gov/stopransomware)
* [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/)
