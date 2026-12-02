# Relatório técnico — Entrega 4

**Projeto:** Projeto Integrador — Segurança Aplicada ao Desenvolvimento  
**Branch:** Entrega4  
**Data/ambiente final:** preencher após execução no Windows.

## 1. Objetivo e método
Auditar a aplicação antes/depois de correções verificáveis, revisar dependências e configurações, mapear achados a OWASP Top 10:2025, OWASP ASVS 5.0.0 e ISO/IEC 27002:2022, executar retestes e preservar evidências. Escopo limitado ao próprio projeto e laboratório autorizado em loopback 127.0.0.1/32.

O modo antes extrai o commit ancestral imediatamente anterior à E4 (9958826087b0c3653ba80b45c1963d5f5b09d4dd) para pasta temporária, sem checkout nem alteração da branch. O modo depois audita o código atual. Bandit pode analisar as duas árvores; pip-audit examina somente o ambiente instalado no momento.

## 2. Matriz de achados
| ID | Achado | Risco | Correção | Referências |
|---|---|---|---|---|
| ACH-01 | Ausência de limitação de tentativas | Alto | Bloqueio temporário após cinco falhas em 15 min, por cinco min | OWASP A07; ASVS 6.1.1/6.3.1; ISO 8.5 |
| ACH-02 | Enumeração temporal | Médio | Hash Argon2id fictício para usuário inexistente, pré-calculado | OWASP A07; ASVS 6.3.8; ISO 8.5 |
| ACH-03 | Eventos de autenticação sem logs | Médio | Logs de cadastro/login/falha/bloqueio sem senha e com sanitização | OWASP A09; ASVS 16.3.1/16.4.1; ISO 8.15 |
| ACH-04 | Parser XML vulnerável a XXE | Médio | defusedxml rejeita entidades internas/externas; DOCTYPE simples Nmap aceito | OWASP A05 Injeção (CWE-611); ASVS 1.5.1; ISO 8.28 |
| ACH-05 | Senha padrão fixa em teste | Baixo | Sem fallback; TESTE_SENHA ou getpass; sem alegar uso de vault | OWASP A02; ASVS 13.3.1 parcial; ISO 5.17/8.28 |
| ACH-06 | Dependências sem versões fixadas | Médio | Lock runtime/testes e pins de ferramentas; pip-audit | OWASP A03; ASVS 15.2.1/15.2.4; ISO 8.8 |
| ACH-07 | Stack trace exposto ao usuário | Baixo | Mensagem genérica; detalhes somente no log | OWASP A10; ASVS 16.5.1; ISO 8.28 |

A matriz mensurada é gerada por auditoria_app.py --comparar em evidencias/entrega4_matriz_final.md e CSV. Não declarar corrigido se resultado for NÃO EXECUTADO ou ABERTO.

## 3. Revisões transversais
Criptografia E1/E2: revisão de Argon2id (46 MiB, t=1, p=1), AES-256-GCM, RSA-OAEP/SHA-256 com RSA 3072 bits, Ed25519 e proteção de chaves privadas por senha. Referências ASVS 11.4.2 e ISO 27002 8.24. Revisão de configuração, não certificação formal.

Exposição E3: auditoria consulta evidências OpenSSH/Nmap, valida loopback 127.0.0.1/32, SSH sem autenticação por senha e portas necessárias. A autorização é conferida na data da varredura gravada no XML; isso reconhece evidência histórica e não prorroga a autorização para novas varreduras. Evidências ausentes/inconsistentes resultam em NÃO EXECUTADO/ATENÇÃO.

Segredos: .gitignore cobre chaves, certificados, SQLite, .env e logs; verificador lista arquivos sensíveis atualmente versionados. Não examina todo o histórico Git.

## 4. Resultados efetivos — preencher após execução local
- Python/Windows: [preencher]
- Pytest: [registrar contagem real]
- pip-audit: [vulnerabilidades/IDs ou erro de consulta/rede]
- Bandit antes/depois: [severidades e IDs; justificar alertas residuais]. O escopo é a lista explícita de módulos da aplicação em auditoria_app.py; testes, demos, ambiente virtual e o próprio script de auditoria não entram nessa contagem.
- Exposição E3: [REVISADO / NÃO EXECUTADO / ATENÇÃO e justificativa]
- Demonstrações/capturas/vídeo: [identificar arquivos]

Evidências esperadas: logs de auditoria antes/depois, JSON de resultados, matriz Markdown/CSV, Bandit antes/depois, JSON pip-audit e log pytest. Capturas/vídeo devem ser produzidos no Windows. Não anexar bancos, chaves, .env ou logs com dados pessoais.

## 5. Riscos residuais
- Sem consulta a senhas vazadas (ASVS 6.2.12).
- getpass/variável de ambiente não equivalem a vault (ASVS 13.3.1 parcial).
- Bloqueio por usuário pode sofrer DoS; serviço público requer limites por IP/dispositivo, recuperação e monitoramento.
- SQLite não cifra o arquivo em repouso.
- Lock/pip-audit não provam origem dos pacotes nem evitam dependency confusion (ASVS 15.2.4).
- Verificação de segredos não examina histórico Git; credenciais expostas devem ser revogadas/rotacionadas.
- Alertas Bandit de subprocess exigem revisão; Nmap usa lista de argumentos, sem shell, com alvo/portas validados.

## Referências
OWASP Top 10:2025 https://owasp.org/www-project-top-ten/  
OWASP ASVS 5.0.0 https://asvs.owasp.org/  
OWASP XXE Prevention https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html  
OWASP Password Storage https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html  
ISO/IEC 27002:2022; pip-audit https://pypi.org/project/pip-audit/; Bandit https://bandit.readthedocs.io/.
