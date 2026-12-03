| ID | Achado | Risco | OWASP Top 10:2025 | ASVS 5.0.0 | ISO 27002:2022 | Correção | Antes → Depois |
|---|---|---|---|---|---|---|---|
| ACH-01 | Ausencia de limite de tentativas de login | Alto | A07 - Falhas de autenticacao | 6.1.1; 6.3.1 | 8.5 | Bloqueio temporario de 5 minutos apos 5 falhas em 15 minutos. | ABERTO → CORRIGIDO |
| ACH-02 | Enumeracao de usuarios por tempo de resposta | Médio | A07 - Falhas de autenticacao | 6.3.8 | 8.5 | Hash Argon2id ficticio para usuario inexistente, com os mesmos parametros. | ABERTO → CORRIGIDO |
| ACH-03 | Eventos de autenticacao sem registro | Médio | A09 - Falhas de logging e alertas | 16.3.1; 16.4.1 | 8.15 | Logs de cadastro/login/bloqueio sem senha e com sanitizacao. | ABERTO → CORRIGIDO |
| ACH-04 | Parser XML vulneravel a XXE | Médio | A05 Injeção (CWE-611) | 1.5.1 | 8.28 | defusedxml rejeita entidades internas e externas. | ABERTO → CORRIGIDO |
| ACH-05 | Senha padrao fixa no script de testes | Baixo | A02 - Configuracao insegura | 13.3.1 (parcial) | 5.17; 8.28 | Sem fallback; TESTE_SENHA ou getpass. Nao ha vault dedicado. | ABERTO → CORRIGIDO |
| ACH-06 | Dependencias sem versoes fixadas | Médio | A03 - Falhas na cadeia de suprimentos | 15.2.1; 15.2.4 | 8.8 | Lock de versoes exatas e revisao com pip-audit. | ABERTO → CORRIGIDO |
| ACH-07 | Excecoes expoem stack trace | Baixo | A10 - Tratamento inadequado de excecoes | 16.5.1 | 8.28 | Mensagem generica ao usuario; detalhes somente no log. | ABERTO → CORRIGIDO |
| bandit | alto 0 | medio 1 | baixo 3 | alto 0 | medio 0 | baixo 2 |

Riscos residuais:

| Item | Referência | Justificativa |
|---|---|---|
| Sem consulta a senhas vazadas | ASVS 6.2.12 | A aplicacao nao consulta bases de senhas comprometidas. |
| Bloqueio por usuario pode sofrer DoS | ASVS 6.1.1 / ISO 8.5 | Em servico publico, complementar com limites por IP/dispositivo e recuperacao segura. |
| Nao ha cofre dedicado de segredos | ASVS 13.3.1 parcial | getpass/variavel de ambiente nao substituem vault com ciclo de vida e controle de acesso. |
| SQLite nao cifra o arquivo em repouso | ISO 27002 8.24 | O banco persiste hash Argon2id, nao a senha em texto puro. |
| Lock/pip-audit nao comprovam proveniencia | ASVS 15.2.4 / OWASP A03 | Em producao, usar fontes confiaveis, hashes/proveniencia e politica de atualizacao. |
| Verificador nao cobre todo o historico Git | Gestao de segredos | Credenciais ja expostas devem ser revogadas e rotacionadas. |
