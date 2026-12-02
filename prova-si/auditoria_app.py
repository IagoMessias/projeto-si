"""Auditoria reprodutivel antes/depois para a Entrega 4.

Na versao 'antes', extrai o commit 9958826 (estado imediatamente anterior a E4)
para pasta temporaria, sem checkout ou alteracao da branch.
"""
from __future__ import annotations
import argparse, csv, json, os, re, statistics, subprocess, sys, tarfile, tempfile, time, io
from contextlib import contextmanager
from pathlib import Path
from datetime import date

RAIZ = Path(__file__).resolve().parent
REPO = RAIZ.parent
EVIDENCIAS = PASTA_EVIDENCIAS = RAIZ / "evidencias"
BASELINE = "9958826087b0c3653ba80b45c1963d5f5b09d4dd"
REVISAO = None
ACHADOS = [
 {"id":"ACH-01","titulo":"Ausencia de limite de tentativas de login","risco":"Alto","owasp":"A07 - Falhas de autenticacao","asvs":"6.1.1; 6.3.1","iso":"8.5","correcao":"Bloqueio temporario de 5 minutos apos 5 falhas em 15 minutos."},
 {"id":"ACH-02","titulo":"Enumeracao de usuarios por tempo de resposta","risco":"Médio","owasp":"A07 - Falhas de autenticacao","asvs":"6.3.8","iso":"8.5","correcao":"Hash Argon2id ficticio para usuario inexistente, com os mesmos parametros."},
 {"id":"ACH-03","titulo":"Eventos de autenticacao sem registro","risco":"Médio","owasp":"A09 - Falhas de logging e alertas","asvs":"16.3.1; 16.4.1","iso":"8.15","correcao":"Logs de cadastro/login/bloqueio sem senha e com sanitizacao."},
 {"id":"ACH-04","titulo":"Parser XML vulneravel a XXE","risco":"Médio","owasp":"A05 Injeção (CWE-611)","asvs":"1.5.1","iso":"8.28","correcao":"defusedxml rejeita entidades internas e externas."},
 {"id":"ACH-05","titulo":"Senha padrao fixa no script de testes","risco":"Baixo","owasp":"A02 - Configuracao insegura","asvs":"13.3.1 (parcial)","iso":"5.17; 8.28","correcao":"Sem fallback; TESTE_SENHA ou getpass. Nao ha vault dedicado."},
 {"id":"ACH-06","titulo":"Dependencias sem versoes fixadas","risco":"Médio","owasp":"A03 - Falhas na cadeia de suprimentos","asvs":"15.2.1; 15.2.4","iso":"8.8","correcao":"Lock de versoes exatas e revisao com pip-audit."},
 {"id":"ACH-07","titulo":"Excecoes expoem stack trace","risco":"Baixo","owasp":"A10 - Tratamento inadequado de excecoes","asvs":"16.5.1","iso":"8.28","correcao":"Mensagem generica ao usuario; detalhes somente no log."},
]
RISCOS = [
 ("Sem consulta a senhas vazadas","ASVS 6.2.12","A aplicacao nao consulta bases de senhas comprometidas."),
 ("Bloqueio por usuario pode sofrer DoS","ASVS 6.1.1 / ISO 8.5","Em servico publico, complementar com limites por IP/dispositivo e recuperacao segura."),
 ("Nao ha cofre dedicado de segredos","ASVS 13.3.1 parcial","getpass/variavel de ambiente nao substituem vault com ciclo de vida e controle de acesso."),
 ("SQLite nao cifra o arquivo em repouso","ISO 27002 8.24","O banco persiste hash Argon2id, nao a senha em texto puro."),
 ("Lock/pip-audit nao comprovam proveniencia","ASVS 15.2.4 / OWASP A03","Em producao, usar fontes confiaveis, hashes/proveniencia e politica de atualizacao."),
 ("Verificador nao cobre todo o historico Git","Gestao de segredos","Credenciais ja expostas devem ser revogadas e rotacionadas."),
]
_PADRAO_SENHA_FIXA = re.compile(r"environ\.get\(\s*['\"](?:TESTE_SENHA|PASSWORD|SECRET|TOKEN|KEY)['\"]\s*,\s*['\"][^'\"]+['\"]", re.I)

_LOG_TMP = None
def _auth():
    global _LOG_TMP
    if _LOG_TMP is None: _LOG_TMP = tempfile.mkdtemp(prefix="e4_audit_log_")
    os.environ["SEGURANCA_LOG_ARQUIVO"] = str(Path(_LOG_TMP) / "audit.log")
    if str(RAIZ) not in sys.path: sys.path.insert(0, str(RAIZ))
    import auth
    return auth

def _resultado(aberto, evidencia):
    return ("NÃO EXECUTADO" if aberto is None else "ABERTO" if aberto else "CORRIGIDO", evidencia)

def ach01():
    with tempfile.TemporaryDirectory() as td:
        a=_auth(); db=Path(td)/"a.db"; pw="Senha-Correta-123"; a.cadastrar_usuario(db,"auditoria",pw)
        for i in range(12): a.autenticar_usuario(db,"auditoria",f"errada-{i}-xxxx")
        aceita=a.autenticar_usuario(db,"auditoria",pw)
    return _resultado(aceita,"Apos 12 falhas, senha correta foi aceita." if aceita else "Apos 12 falhas, senha correta recusada.")

def ach02():
    with tempfile.TemporaryDirectory() as td:
        a=_auth(); db=Path(td)/"t.db"
        for i in range(5): a.cadastrar_usuario(db,f"user{i}","Senha-Correta-123")
        a.autenticar_usuario(db,"user0","aquecimento-xyz"); ex=[]; inex=[]
        for i in range(7):
            t=time.perf_counter(); a.autenticar_usuario(db,f"user{i%5}","Senha-Errada-456"); ex.append(time.perf_counter()-t)
            t=time.perf_counter(); a.autenticar_usuario(db,f"fantasma{i}","Senha-Errada-456"); inex.append(time.perf_counter()-t)
    me=statistics.median(ex); mi=statistics.median(inex); ratio=mi/me if me else 1
    return _resultado(ratio<0.5,f"Mediana existente={me*1000:.1f} ms; inexistente={mi*1000:.1f} ms; razao={ratio:.2f}.")

class _Captura:
    def __init__(self):
        import logging
        self.msg=[]; self.handler=logging.Handler(); self.handler.emit=lambda r:self.msg.append(r.getMessage())

def ach03():
    import logging
    c=_Captura(); root=logging.getLogger(); root.addHandler(c.handler); pw="Senha-Correta-123"
    try:
        with tempfile.TemporaryDirectory() as td:
            a=_auth(); db=Path(td)/"l.db"; a.cadastrar_usuario(db,"auditoria",pw)
            a.autenticar_usuario(db,"auditoria","Senha-Errada-456"); a.autenticar_usuario(db,"auditoria",pw)
    finally: root.removeHandler(c.handler)
    text="\n".join(c.msg); ok=bool(c.msg) and all(x not in text for x in (pw,"Senha-Errada-456"))
    return _resultado(not ok,f"Eventos={len(c.msg)}; senha encontrada no log={not ok}.")

def ach04():
    import varredura
    xml='<?xml version="1.0"?><!DOCTYPE nmaprun [<!ENTITY a "valor">]><nmaprun args="&a;"></nmaprun>'
    with tempfile.TemporaryDirectory() as td:
        p=Path(td)/"bad.xml"; p.write_text(xml,encoding="utf-8")
        try: varredura.ler_xml(p)
        except varredura.ErroNmap: return _resultado(False,"XML com entidade interna rejeitado.")
    return _resultado(True,"Parser aceitou entidade interna declarada.")

def ach05():
    p=RAIZ/"testes_erros.py"
    if not p.exists(): return _resultado(None,"testes_erros.py ausente.")
    lines=[i for i,l in enumerate(p.read_text(encoding="utf-8",errors="replace").splitlines(),1) if _PADRAO_SENHA_FIXA.search(l)]
    return _resultado(bool(lines),f"Fallback nas linhas {lines}." if lines else "Nenhum fallback de senha fixa encontrado.")

def ach06():
    p=RAIZ/"requirements-lock.txt"
    if not p.exists(): return _resultado(True,"requirements-lock.txt ausente.")
    pins=set(); free=[]
    for line in p.read_text(encoding="utf-8").splitlines():
        line=line.strip()
        if not line or line.startswith("#"): continue
        m=re.match(r"^([A-Za-z0-9_.-]+)==([A-Za-z0-9_.+-]+)",line)
        if m: pins.add(m.group(1).lower().replace("_","-"))
        else: free.append(line)
    direct=set(); req=RAIZ/"requirements.txt"
    if req.exists():
        for line in req.read_text(encoding="utf-8").splitlines():
            m=re.match(r"^\s*([A-Za-z0-9_.-]+)",line)
            if m and not line.lstrip().startswith("#"): direct.add(m.group(1).lower().replace("_","-"))
    missing=sorted(direct-pins); opened=bool(free or missing)
    return _resultado(opened,f"Diretas sem pin={missing}; linhas sem versao exata={free[:3]}" if opened else f"{len(pins)} pacotes fixados; dependencias diretas cobertas.")

def ach07():
    env={**os.environ,"SEGURANCA_LOG_ARQUIVO":str(EVIDENCIAS/"audit-temp.log"),"PYTHONUTF8":"1"}
    try: p=subprocess.run([sys.executable,str(RAIZ/"app.py")],input="",capture_output=True,text=True,timeout=30,cwd=RAIZ,env=env,encoding="utf-8",errors="replace")
    except (OSError,subprocess.TimeoutExpired) as e: return _resultado(None,f"Falha ao iniciar app.py: {e}")
    opened="Traceback" in p.stderr
    return _resultado(opened,"EOF gerou stack trace." if opened else "EOF encerrou sem stack trace.")

VERIFICACOES = {"ACH-01":ach01,"ACH-02":ach02,"ACH-03":ach03,"ACH-04":ach04,"ACH-05":ach05,"ACH-06":ach06,"ACH-07":ach07}

def review_crypto():
    try:
        import auth, cripto
        c={"Argon2id":auth.ARGON2_MEMORY_COST>=47104 and auth.ARGON2_TIME_COST>=1 and auth.ARGON2_PARALLELISM==1,
           "AES-256-GCM":cripto.AES_BITS==256 and cripto.NONCE_BYTES==12 and cripto.ALGORITMOS.get("conteudo")=="AES-256-GCM",
           "RSA-OAEP-SHA256":cripto.RSA_BITS>=3072 and cripto.RSA_EXPOENTE==65537 and cripto.ALGORITMOS.get("encapsulamento")=="RSA-OAEP-SHA256",
           "Ed25519":cripto.ALGORITMOS.get("assinatura")=="Ed25519",
           "Chaves privadas protegidas":"BestAvailableEncryption" in Path(cripto.__file__).read_text(encoding="utf-8")}
        return {"controle":"Criptografia E1/E2","status":"REVISADO" if all(c.values()) else "ATENÇÃO","detalhe":"; ".join(f"{k}={'OK' if v else 'VERIFICAR'}" for k,v in c.items())}
    except Exception as e: return {"controle":"Criptografia E1/E2","status":"NÃO EXECUTADO","detalhe":str(e)[:160]}

def review_secrets():
    gi=RAIZ/".gitignore"; txt=gi.read_text(encoding="utf-8",errors="replace") if gi.exists() else ""
    required=("*.pem","*.key","*.p12","*.pfx","*.db",".env",".env.*","logs/","*.log*"); missing=[x for x in required if x not in txt.splitlines()]
    try:
        if REVISAO:
            p=subprocess.run(["git","ls-tree","-r","--name-only",REVISAO,"--","prova-si"],cwd=REPO,capture_output=True,text=True,timeout=30); names=[x.removeprefix("prova-si/") for x in p.stdout.splitlines()]
        else:
            p=subprocess.run(["git","ls-files","-z","--","prova-si"],cwd=REPO,capture_output=True,timeout=30); names=[x.decode("utf-8","replace").removeprefix("prova-si/") for x in p.stdout.split(b"\0") if x]
        if p.returncode: raise RuntimeError("git ls-files falhou")
    except Exception as e: return {"controle":"Gestão de segredos","status":"NÃO EXECUTADO","detalhe":str(e)[:160]}
    sensitive=[x for x in names if x.lower().endswith((".pem",".key",".p12",".pfx",".db",".sqlite",".sqlite3",".log")) or Path(x).name.lower()==".env" or Path(x).name.lower().startswith(".env.")]
    return {"controle":"Gestão de segredos","status":"REVISADO" if not missing and not sensitive else "ATENÇÃO","detalhe":f"Regras ausentes={missing}; arquivos sensiveis versionados={sensitive[:8]}"}

def _ler_evidencia_texto(caminho):
    """Lê evidências UTF-8 ou UTF-16, incluindo saídas padrão do PowerShell."""
    raw = Path(caminho).read_bytes()
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        text = raw.decode("utf-16", errors="replace")
    else:
        text = raw.decode("utf-8-sig", errors="replace")
    return text.replace(chr(0), "")


def review_exposure():
    files = [PASTA_EVIDENCIAS / n for n in ("sshd_depois.txt", "ssh_listen_depois.txt", "nmap_depois_127-0-0-1_tcp.xml")]
    missing = [p.name for p in files if not p.exists()]
    if missing:
        return {"controle": "Exposição/escopo E3", "status": "NÃO EXECUTADO", "detalhe": f"Evidencias ausentes={missing}"}
    try:
        import varredura
        from defusedxml import ElementTree as SafeET
        xml_root = SafeET.parse(str(files[2])).getroot()
        timestamp = xml_root.get("start", "")
        if not timestamp.isdigit():
            raise ValueError("XML Nmap sem timestamp valido para datar a evidencia")
        data_varredura = date.fromtimestamp(int(timestamp))
        scope = varredura.carregar_escopo(varredura.ESCOPO_PADRAO, hoje=data_varredura)
        varredura.validar_alvo("127.0.0.1", scope)
        for host in ("8.8.8.8", "192.168.1.10", "127.0.0.2", "scanme.nmap.org"):
            try:
                varredura.validar_alvo(host, scope)
                raise ValueError(f"Alvo externo aceito: {host}")
            except varredura.ErroEscopo:
                pass
        ssh = _ler_evidencia_texto(files[0]).lower()
        listen = _ler_evidencia_texto(files[1]).lower()
        if ("passwordauthentication no" not in ssh
                or "pubkeyauthentication yes" not in ssh
                or not re.search(r"(?m)^\s*listenaddress\s+127\.0\.0\.1(?::22)?\s*$", ssh)):
            raise ValueError("OpenSSH nao comprova loopback:22/chave publica/sem senha")
        if not re.search(r"(?m)^\s*127\.0\.0\.1\s+22\s*$", listen):
            raise ValueError("Listen nao comprova loopback:22")
        n = varredura.ler_xml(files[2])
        hosts = {x.host for x in n.portas}
        ports = {f"{x.porta}/{x.protocolo}" for x in n.portas}
        if n.hosts_ativos != 1 or hosts - {"127.0.0.1"} or ports != {"22/tcp", "8000/tcp"}:
            missing_ports = {"22/tcp", "8000/tcp"} - ports
            extra_ports = ports - {"22/tcp", "8000/tcp"}
            raise ValueError(f"Hosts={hosts}; portas={ports}; servicos ausentes={missing_ports}; portas inesperadas={extra_ports}")
        detalhe = (f"Evidencia historica de {data_varredura.isoformat()}; autorizacao valida ate {scope.validade_ate.isoformat()}; "
                   "loopback 127.0.0.1/32; SSH sem senha; portas 22 e 8000/tcp.")
        return {"controle": "Exposição/escopo E3", "status": "REVISADO", "detalhe": detalhe}
    except Exception as e:
        return {"controle": "Exposição/escopo E3", "status": "ATENÇÃO", "detalhe": f"{type(e).__name__}: {e}"[:200]}


def review_devtools():
    p=RAIZ/"requirements-dev.txt"
    if not p.exists(): return {"controle":"Ferramentas","status":"ATENÇÃO","detalhe":"requirements-dev.txt ausente"}
    pins={m.group(1).lower():m.group(2) for m in re.finditer(r"^([\w.-]+)==([\w.+-]+)$",p.read_text(encoding="utf-8"),re.M)}
    ok="pip-audit" in pins and "bandit" in pins
    return {"controle":"Ferramentas","status":"REVISADO" if ok else "ATENÇÃO","detalhe":f"pip-audit=={pins.get('pip-audit','ausente')}; bandit=={pins.get('bandit','ausente')}"}

def run_pip_audit():
    try:
        p=subprocess.run([sys.executable,"-m","pip_audit","--local","--format","json"],cwd=RAIZ,capture_output=True,text=True,timeout=300,encoding="utf-8",errors="replace")
        EVIDENCIAS.mkdir(parents=True,exist_ok=True)
        raw=p.stdout or ""
        try:
            data=json.loads(raw or "{}")
        except json.JSONDecodeError as erro:
            (EVIDENCIAS/"entrega4_pip_audit.json").write_text(
                json.dumps({"erro_json":str(erro),"stdout":raw,"stderr":p.stderr},ensure_ascii=False,indent=2),
                encoding="utf-8")
            return {"ferramenta":"pip-audit","status":"ERRO / VER SAIDA","detalhe":f"Saida nao reconhecida; codigo={p.returncode}; {p.stderr[:250]}"}
        # pip-audit 2.x retorna um objeto com a lista em 'dependencies';
        # versões anteriores/formatos alternativos podem retornar a própria lista.
        if isinstance(data,dict):
            deps=data.get("dependencies",[])
        elif isinstance(data,list):
            deps=data
        else:
            deps=[]
        if not isinstance(deps,list):
            deps=[]
        vulns=[]
        for dep in deps:
            if not isinstance(dep,dict):
                continue
            for vuln in dep.get("vulns",[]) or []:
                if isinstance(vuln,dict):
                    vulns.append((dep.get("name"),vuln.get("id","ID desconhecido")))
                else:
                    vulns.append((dep.get("name"),str(vuln)))
        (EVIDENCIAS/"entrega4_pip_audit.json").write_text(json.dumps(data,ensure_ascii=False,indent=2),encoding="utf-8")
        if vulns:
            status=f"VULNERABILIDADES: {len(vulns)}"
            detail=str(vulns[:10])
        elif p.returncode==0:
            status="SEM VULNERABILIDADES CONHECIDAS"
            detail=f"{len(deps)} dependencias examinadas; nenhuma vulnerabilidade conhecida reportada."
        else:
            status="ERRO / VER SAIDA"
            detail=f"Codigo de saida={p.returncode}; {p.stderr[:300] or raw[:300]}"
        return {"ferramenta":"pip-audit","status":status,"detalhe":detail[:400]}
    except Exception as e: return {"ferramenta":"pip-audit","status":"NÃO EXECUTADO","detalhe":str(e)[:180]}

BANDIT_ARQUIVOS = (
    "app.py", "auth.py", "database.py", "varredura.py", "cripto.py",
    "analise_portas.py", "auditoria_ssh.py", "seguranca_log.py",
)


def run_bandit(root=None,label="depois"):
    root=Path(root or RAIZ)
    try:
        # Analisa modulos da aplicacao. Exclui ambiente virtual, testes, demos
        # e o proprio harness de auditoria para manter o antes/depois comparavel.
        targets=[str(root/name) for name in BANDIT_ARQUIVOS if (root/name).is_file()]
        if not targets:
            return {"ferramenta":"bandit","status":"NÃO EXECUTADO","detalhe":"Nenhum modulo de aplicacao encontrado."}
        cmd=[sys.executable,"-m","bandit","-q","-f","json",*targets]
        p=subprocess.run(cmd,cwd=root,capture_output=True,text=True,timeout=300,encoding="utf-8",errors="replace")
        data=json.loads(p.stdout or "{}")
        EVIDENCIAS.mkdir(parents=True,exist_ok=True)
        (EVIDENCIAS/f"entrega4_bandit_{label}.json").write_text(json.dumps(data,ensure_ascii=False,indent=2),encoding="utf-8")
        issues=data.get("results",[]); counts={s:sum(x.get("issue_severity")==s for x in issues) for s in ("HIGH","MEDIUM","LOW")}
        ids=[x.get("test_id") for x in issues if x.get("issue_severity") in ("HIGH","MEDIUM")]
        detail="IDs medios/altos: "+", ".join(ids[:15]) if ids else "Sem achados medios/altos."
        detail+=f"; modulos analisados={len(targets)}; codigo_saida={p.returncode}"
        return {"ferramenta":"bandit","status":f"alto {counts['HIGH']} | medio {counts['MEDIUM']} | baixo {counts['LOW']}","detalhe":detail}
    except Exception as e: return {"ferramenta":"bandit","status":"NÃO EXECUTADO","detalhe":str(e)[:180]}

@contextmanager
def usar_codigo(root,revision=None):
    global RAIZ,REVISAO,_LOG_TMP
    names=("auth","database","seguranca_log","varredura","cripto"); saved={n:sys.modules.pop(n,None) for n in names}; oldpath=list(sys.path)
    oldroot,oldrev,oldlog=RAIZ,REVISAO,_LOG_TMP; oldenv=os.environ.get("SEGURANCA_LOG_ARQUIVO")
    RAIZ=Path(root); REVISAO=revision; _LOG_TMP=None; sys.path.insert(0,str(RAIZ))
    try: yield
    finally:
        log=sys.modules.get("seguranca_log")
        if log:
            try: log.fechar()
            except Exception: pass
        for n in names:
            sys.modules.pop(n,None)
            if saved[n] is not None: sys.modules[n]=saved[n]
        sys.path[:]=oldpath; RAIZ,REVISAO,_LOG_TMP=oldroot,oldrev,oldlog
        if oldenv is None: os.environ.pop("SEGURANCA_LOG_ARQUIVO",None)
        else: os.environ["SEGURANCA_LOG_ARQUIVO"]=oldenv

def extract_baseline(dest):
    paths=["prova-si/.gitignore","prova-si/app.py","prova-si/auth.py","prova-si/database.py","prova-si/varredura.py","prova-si/testes_erros.py","prova-si/requirements.txt","prova-si/cripto.py","prova-si/escopo_lab.json","prova-si/analise_portas.py","prova-si/auditoria_ssh.py","prova-si/demo.py","prova-si/demo_e2.py","prova-si/demo_e3.py","prova-si/evidencias/sshd_depois.txt","prova-si/evidencias/ssh_listen_depois.txt","prova-si/evidencias/nmap_depois_127-0-0-1_tcp.xml"]
    p=subprocess.run(["git","archive","--format=tar",BASELINE,*paths],cwd=REPO,capture_output=True,timeout=60)
    if p.returncode: raise RuntimeError(p.stderr.decode("utf-8","replace")[-300:])
    with tarfile.open(fileobj=io.BytesIO(p.stdout),mode="r:") as archive: archive.extractall(dest, filter="data")
    root=Path(dest)/"prova-si"
    if not (root/"auth.py").exists(): raise RuntimeError("Baseline sem auth.py")
    return root

def audit(with_tools=True):
    results=[]
    for a in ACHADOS:
        try: status,evidence=VERIFICACOES[a["id"]]()
        except Exception as e: status,evidence="NÃO EXECUTADO",f"{type(e).__name__}: {str(e)[:120]}"
        results.append({**a,"status":status,"evidencia":evidence})
    try:
        import seguranca_log; seguranca_log.fechar()
    except Exception: pass
    tools=([run_pip_audit(),run_bandit(label="depois")] if with_tools else [])
    reviews=[review_crypto(),review_secrets(),review_devtools(),review_exposure()]
    return {"resultados":results,"ferramentas":tools,"revisoes":reviews}

def auditar(com_ferramentas=True): return audit(com_ferramentas)
def verificar_senha_fixa(): return ach05()
def verificar_lock(): return ach06()
def verificar_ferramentas_dev(): return review_devtools()
def verificar_exposicao(): return review_exposure()

def _tool_baseline(root): return [run_bandit(root,label="antes")]
def show(data):
    lines=["ID | RISCO | STATUS | ACHADO","-"*88]
    for r in data["resultados"]: lines += [f"{r['id']} | {r['risco']} | {r['status']} | {r['titulo']}","  -> "+r["evidencia"]]
    for sec in ("ferramentas","revisoes"):
        for x in data.get(sec,[]): lines.append(f"{x.get('ferramenta',x.get('controle'))}: {x['status']} - {x['detalhe']}")
    return "\n".join(lines)

def save(data,label):
    EVIDENCIAS.mkdir(parents=True,exist_ok=True); p=EVIDENCIAS/f"entrega4_resultado_{label}.json"; p.write_text(json.dumps(data,ensure_ascii=False,indent=2),encoding="utf-8"); return p

def matriz_markdown(antes,depois):
    pos={x["id"]:x for x in depois["resultados"]}; lines=["| ID | Achado | Risco | OWASP Top 10:2025 | ASVS 5.0.0 | ISO 27002:2022 | Correção | Antes → Depois |","|---|---|---|---|---|---|---|---|"]
    for a in antes["resultados"]:
        d=pos.get(a["id"],{"status":"-"}); lines.append(f"| {a['id']} | {a['titulo']} | {a['risco']} | {a['owasp']} | {a['asvs']} | {a['iso']} | {a['correcao']} | {a['status']} → {d['status']} |")
    for f in antes.get("ferramentas",[]):
        now=next((x for x in depois.get("ferramentas",[]) if x.get("ferramenta")==f.get("ferramenta")),None)
        if now: lines.append(f"| {f['ferramenta']} | {f['status']} | {now['status']} |")
    lines += ["","Riscos residuais:","","| Item | Referência | Justificativa |","|---|---|---|"]
    lines += [f"| {a} | {b} | {c} |" for a,b,c in RISCOS]
    return "\n".join(lines)+"\n"

def compare():
    try:
        a=json.loads((PASTA_EVIDENCIAS/"entrega4_resultado_antes.json").read_text(encoding="utf-8")); d=json.loads((PASTA_EVIDENCIAS/"entrega4_resultado_depois.json").read_text(encoding="utf-8"))
    except Exception: print("Execute --rotulo antes e --rotulo depois primeiro."); return 1
    text=matriz_markdown(a,d); PASTA_EVIDENCIAS.mkdir(parents=True,exist_ok=True); (PASTA_EVIDENCIAS/"entrega4_matriz_final.md").write_text(text,encoding="utf-8")
    with (PASTA_EVIDENCIAS/"entrega4_matriz_final.csv").open("w",newline="",encoding="utf-8-sig") as f:
        w=csv.writer(f); w.writerow(["id","achado","risco","owasp","asvs","iso","correcao","status_antes","status_depois"])
        pos={x["id"]:x for x in d["resultados"]}
        for x in a["resultados"]:
            y=pos.get(x["id"],{"status":"-"}); w.writerow([x[k] for k in ("id","titulo","risco","owasp","asvs","iso","correcao")]+[x["status"],y["status"]])
    print(text); return 0
comparar=compare

def main(argv=None):
    p=argparse.ArgumentParser(description="Auditoria de seguranca da Entrega 4")
    p.add_argument("--rotulo",choices=("antes","depois"),default="antes"); p.add_argument("--comparar",action="store_true"); p.add_argument("--sem-ferramentas",action="store_true")
    a=p.parse_args(argv)
    if a.comparar: return compare()
    try:
        if a.rotulo=="antes":
            with tempfile.TemporaryDirectory(prefix="e4_baseline_") as td:
                root=extract_baseline(Path(td))
                with usar_codigo(root,BASELINE):
                    data=audit(False)
                    if not a.sem_ferramentas: data["ferramentas"]=_tool_baseline(root)
            data["fonte_baseline"]=BASELINE
        else:
            with usar_codigo(RAIZ):
                data=audit(not a.sem_ferramentas)
            data["fonte_baseline"]=None
    except Exception as e: print(f"ERRO: {type(e).__name__}: {e}",file=sys.stderr); return 2
    print(show(data)); print("\nJSON:",save(data,a.rotulo)); return 0

if __name__=="__main__": sys.exit(main())
