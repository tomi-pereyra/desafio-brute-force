# Estudos de Cibersegurança — Auditoria de Autenticação, Força Bruta e Estratégias de Defesa

Documentação de estudos, reflexões técnicas e exemplos de código baseados nas aulas práticas do desafio da **DIO** sobre cenários de autenticação vulnerável em ambientes controlados (**Kali Linux**, **Medusa**, **Metasploitable 2** e **DVWA**), com foco no entendimento dos riscos e na aplicação de medidas de prevenção.

> **Aviso Ético:** Todo o conteúdo registrado neste repositório tem finalidade estritamente educacional e defensiva. Os cenários analisados referem-se exclusivamente a laboratórios locais isolados em rede *Host-Only*, nunca a sistemas de terceiros ou ambientes sem autorização expressa.

---

## 1. Arquitetura do Laboratório Controlado

Um dos aprendizados centrais das aulas é a importância de isolar completamente o ambiente de estudos antes de qualquer teste de segurança:

```mermaid
flowchart LR
    Host["Máquina Host (VirtualBox)"]
    subgraph RedePrivada ["Rede Interna Isolada (Host-Only)"]
        Kali["VM 1: Kali Linux<br/>(Estação de Auditoria)"]
        Target["VM 2: Metasploitable 2 + DVWA<br/>(Ambiente Vulnerável de Estudo)"]
        Kali <-->|"Comunicação local sem acesso à internet"| Target
    end
    Host --- RedePrivada
```

### Boas práticas adotadas na preparação do ambiente
- **Rede *Host-Only*:** permite que apenas as máquinas virtuais conversem entre si em uma sub-rede privada, impedindo qualquer tráfego acidental para a internet ou para a rede externa.
- **Snapshots antes dos testes:** criar um *snapshot* inicial da máquina alvo garante restauração imediata ao estado limpo caso alguma configuração seja alterada durante os experimentos.
- **Validação de conectividade e escopo:** antes de auditar qualquer serviço, confirma-se o endereço IP local da máquina alvo (`ip a`) e a alcançabilidade controlada (`ping -c 3 <IP_ALVO>`).

---

## 2. Conceitos Fundamentais de Autenticação e Vetores Estudados

Nas aulas foram diferenciadas três abordagens recorrentes contra mecanismos de autenticação, cada uma com características próprias de detecção e defesa:

| Técnica | Como funciona | Principal risco / característica | Defesa prioritária |
| :--- | :--- | :--- | :--- |
| **Força Bruta / Dicionário** | Testa muitas combinações de senhas (geralmente a partir de *wordlists*) contra uma mesma conta. | Alto volume de falhas em um único usuário; relativamente fácil de detectar quando há controles básicos. | *Account lockout* temporário, *rate limiting* por conta/IP e senhas longas. |
| **Password Spraying** | Inverte a lógica: testa **poucas senhas muito comuns** (ex.: senhas padrão ou sazonais) em **vários usuários diferentes**, com pausas entre tentativas. | **Furtivo:** cada conta recebe apenas 1 ou poucas falhas, evitando o bloqueio tradicional por usuário. | MFA, bloqueio de senhas comuns na criação, *rate limiting* por IP/origem e detecção comportamental (UEBA). |
| **Credential Stuffing** | Reutiliza pares de e-mail/usuário e senha vazados em outros serviços. | Alta taxa de sucesso devido à reutilização de senhas pelos próprios usuários em plataformas distintas. | Senhas únicas por serviço (gerenciador de senhas), MFA e monitoramento de credenciais vazadas. |

---

## 3. Panorama Comparativo de Ferramentas de Auditoria

Embora o foco das aulas seja o **Medusa**, conhecer o ecossistema de ferramentas ajuda a escolher o recurso certo para cada tipo de auditoria autorizada:

| Ferramenta | Especialidade | Pontos fortes | Limitações |
| :--- | :--- | :--- | :--- |
| **Medusa** | Auditoria de autenticação em rede (online) | Alta velocidade, arquitetura modular e paralelismo (*multithread*) para múltiplos protocolos (FTP, HTTP, SSH, SMB, etc.). | Menos flexível para fluxos web complexos com tokens dinâmicos ou múltiplas etapas. |
| **Hydra** | Auditoria de rede multiprotocolo | Compatibilidade com dezenas de protocolos e bancos de dados; paralelismo eficiente. | Não é voltada para auditoria offline de hashes. |
| **Ncrack** | Auditoria em redes corporativas | Integrável ao **Nmap**; ajusta concorrência conforme latência e largura de banda. | Menos adaptável para formulários HTML complexos. |
| **John the Ripper** | Auditoria **offline** de senhas | Excelente para avaliar robustez de *hashes* (MD5, SHA, arquivos protegidos) com regras de mutação em auditorias internas e forense. | Não interage com serviços de rede online. |
| **WPScan** | Auditoria específica de WordPress | Enumera plugins, temas e vulnerabilidades conhecidas integradas a base própria. | Restrita ao ecossistema WordPress. |
| **Patator** | Auditoria altamente customizável | Controle fino sobre cabeçalhos HTTP, parâmetros, respostas e atrasos. | Curva de aprendizado maior; exige configuração mais técnica. |

---

## 4. Os 3 Cenários Práticos Estudados (Resumo Técnico)

### 4.1. Cenário 1 — Serviços de Rede Legados (FTP)

**O que foi aprendido:**
1. **Enumeração inicial:** toda auditoria começa mapeando quais portas estão expostas e quais versões de serviço respondem. Um ponto crítico destacado nas aulas é que **banners e versões expostas** (por exemplo, identificar exatamente a versão de um servidor FTP ou SSH) facilitam enormemente o trabalho de quem procura falhas conhecidas.
2. **Impacto de credenciais padrão:** contas padrão de laboratório (como usuário e senha iguais) ilustram como serviços mal configurados ou legados tornam-se portas de entrada triviais.
3. **Estrutura conceitual da auditoria:**
   - Mapeamento de portas e versões em laboratório:
     ```bash
     nmap -sV -p 21,22,80,139,445 <IP_LAB_HOST_ONLY>
     ```
   - Na auditoria com o **Medusa**, definem-se: o host alvo (`-h`), os arquivos de usuários e senhas de teste (`-U` e `-P`), o módulo do protocolo auditado (`-M ftp`) e o nível de paralelismo em *threads* (`-t`).
   - Em seguida, valida-se manualmente a exposição confirmando o comportamento do serviço.

**Lição defensiva:** desativar FTP sempre que possível e migrar para **SFTP** ou **SCP** com autenticação forte (chaves SSH) e ocultar banners desnecessários.

---

### 4.2. Cenário 2 — Formulários Web (DVWA)

**O que foi aprendido:**
1. **Inspeção do fluxo HTTP:** antes de avaliar um login web, usa-se o **DevTools do navegador (aba Network)** para observar:
   - O método de envio (`POST`);
   - O caminho do endpoint (`/dvwa/login.php`);
   - Os nomes exatos dos campos enviados no corpo do formulário (`username`, `password`, `Login`);
   - A mensagem retornada quando a autenticação falha (ex.: `Login failed`), usada por ferramentas automatizadas como indicador para diferenciar falha de sucesso.
2. **Por que muitos formulários modernos resistem a automação simples:**
   - **Tokens anti-CSRF:** valores únicos por sessão que invalidam requisições repetidas sem renovação do token (muitos frameworks como Django já trazem essa proteção por padrão);
   - **Cookies de sessão obrigatórios** e **CAPTCHA**, que exigem contexto válido ou verificação humana;
   - **Mensagens de erro genéricas**, evitando revelar se o usuário existe ou não.
3. **Descoberta de opções de módulo:** no Medusa, é possível consultar os parâmetros suportados por um módulo específico (como cabeçalhos customizados ou cookies) com:
   ```bash
   medusa -M http -q
   ```

**Lição defensiva:** um simples formulário de login exposto sem *rate limiting*, CSRF, CAPTCHA/bloqueio progressivo e MFA pode comprometer toda a aplicação — independentemente do tamanho da empresa.

---

### 4.3. Cenário 3 — Enumeração SMB e *Password Spraying*

**O que foi aprendido:**
1. **O papel do SMB (Server Message Block):** protocolo usado para compartilhamento de arquivos, pastas, impressoras e autenticação em redes internas Windows e Linux (via **Samba**). Quando exposto ou mal segmentado, torna-se um alvo de alto impacto em redes corporativas.
2. **Por que enumerar antes de testar senhas:** tentar credenciais contra contas inexistentes gera ruído e alertas desnecessários. Ferramentas como o `enum4linux` demonstram como configurações permissivas no SMB podem vazar contas locais, grupos, *RIDs* e políticas do sistema:
   ```bash
   enum4linux -a <IP_LAB_HOST_ONLY> | tee enum4_output.txt
   ```
3. **A lógica do *Password Spraying*:** ao invés de testar centenas de senhas em uma única conta (o que dispara *lockout*), testam-se poucas senhas extremamente comuns (como senhas temporárias de *onboarding* nunca alteradas) contra uma lista de contas reais, mantendo baixa concorrência e intervalos maiores.
4. **Validação de exposição de compartilhamentos:** após identificar uma credencial fraca, o comando `smbclient -L //<IP_LAB_HOST_ONLY> -U <USUARIO>` mostra quais compartilhamentos de rede ficam acessíveis para aquela conta.

**Lição defensiva:** nenhuma vulnerabilidade de software precisou ser explorada neste cenário — apenas informação exposta por má configuração somada a senhas previsíveis. Restringir o SMB à rede interna, desabilitar enumeração anônima e exigir MFA quebram essa cadeia.

---

## 5. Exemplo de Código Defensivo

Para consolidar o lado prático da defesa, foi implementado em [`exemplos/defesa_login.py`](exemplos/defesa_login.py) um serviço demonstrativo em Python reunindo os principais controles recomendados nas aulas:

- **Política de senhas fortes:** tamanho mínimo, complexidade e bloqueio de senhas comuns (*blocklist*).
- **Armazenamento seguro:** derivação de chave com `PBKDF2-HMAC-SHA256` + *salt* aleatório por usuário e comparação em tempo constante (`hmac.compare_digest`).
- **Proteção contra força bruta tradicional:** bloqueio temporário por conta após excesso de falhas em uma janela de tempo.
- **Proteção contra *password spraying*:** controle de taxa (*rate limiting*) também por **IP de origem**, barrando tentativas espalhadas em múltiplas contas.
- **Prevenção de enumeração de usuários:** resposta sempre genérica (`"Credenciais inválidas."`) e tempo de resposta equilibrado mesmo quando a conta não existe.

Trecho ilustrativo da validação em tempo constante e resposta genérica:

```python
record = self._users.get(username)
if record is None:
    # Mantém o custo computacional semelhante para dificultar enumeração por tempo
    self._hash_password(password, b"0" * 16)
    valid = False
else:
    salt, expected_digest = record
    candidate_digest = self._hash_password(password, salt)
    valid = hmac.compare_digest(candidate_digest, expected_digest)
```

---

## 6. Matriz de Mitigação e Evolução das Defesas

### Controles essenciais de prevenção
1. **Autenticação Multifator (MFA):** mesmo que uma senha seja descoberta ou vazada, o segundo fator impede o acesso imediato.
2. **Política de senhas fortes e únicas:** bloquear senhas comuns/vazadas, exigir troca imediata de senhas iniciais e incentivar gerenciadores de senhas.
3. **Bloqueio e limitação de taxa (*Rate Limiting*):** aplicar limites tanto por conta quanto por IP/origem para conter força bruta e *password spraying*.
4. **Higiene de superfície de ataque:** desativar serviços desnecessários (ex.: FTP/Telnet), substituir por alternativas criptografadas (SFTP/SSH) e manter sistemas atualizados.
5. **Segmentação de rede:** serviços internos como SMB nunca devem ficar expostos à internet ou acessíveis sem restrição.
6. **Monitoramento inteligente e auditorias periódicas:** correlacionar logs de autenticação (horário, geolocalização, dispositivo, padrão de navegação) com ferramentas de detecção de anomalias / IA e realizar auditorias autorizadas regularmente.

---

## 7. Reflexões Finais de Aprendizado

- **A segurança falha quando o básico é negligenciado:** o ponto mais marcante das aulas é perceber que incidentes graves raramente dependem de falhas complexas de software (*zero-days*). Na prática, serviços expostos sem necessidade, configurações padrão e senhas fracas continuam sendo o vetor mais explorado.
- **Defesa em profundidade é indispensável:** investir apenas em firewall ou antivírus não compensa falhas de controle de acesso, ausência de MFA ou falta de monitoramento de logs.
- **Não existe "a melhor ferramenta", mas a ferramenta adequada ao problema:** compreender tanto ferramentas tradicionais (como Medusa e Nmap) quanto defesas modernas baseadas em comportamento (UEBA/IA) amplia a visão tanto ofensiva quanto defensiva em cibersegurança.
- **Mentalidade preventiva:** simular cenários em ambiente controlado e isolado transforma conceitos teóricos em consciência técnica real — permitindo projetar sistemas mais resilientes desde o desenvolvimento até a operação.
