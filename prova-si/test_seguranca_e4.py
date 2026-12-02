"""Testes de regressao dos controles principais da Entrega 4."""
import subprocess
import sys

import pytest

import auth
import seguranca_log
import varredura
import auditoria_app


@pytest.fixture
def conta(tmp_path):
    banco = tmp_path / "usuarios.db"
    log = tmp_path / "seguranca.log"
    seguranca_log.configurar(log)
    auth.cadastrar_usuario(banco, "alice", "Senha-Correta-123")
    yield banco, log
    seguranca_log.fechar()


def test_bloqueia_login_apos_cinco_falhas(conta):
    banco, _ = conta
    for n in range(auth.MAX_FALHAS_LOGIN):
        estado = auth.autenticar_com_status(banco, "alice", f"senha-errada-{n}", agora=1000 + n)
    assert estado == auth.STATUS_INVALIDO
    assert auth.autenticar_com_status(banco, "alice", "Senha-Correta-123", agora=1010) == auth.STATUS_BLOQUEADO


def test_bloqueio_tem_expiracao(conta):
    banco, _ = conta
    for n in range(auth.MAX_FALHAS_LOGIN):
        auth.autenticar_com_status(banco, "alice", f"senha-errada-{n}", agora=1000)
    depois = 1000 + auth.BLOQUEIO_SEGUNDOS + 1
    assert auth.autenticar_com_status(banco, "alice", "Senha-Correta-123", agora=depois) == auth.STATUS_OK


def test_hash_ficticio_usa_argon2id_com_parametros_esperados():
    hash_fake = auth._hash_ficticio()
    assert hash_fake.startswith("$argon2id$")
    assert auth._HASHER.verify(hash_fake, "senha-ficticia-sem-uso-real")
    assert auth.ARGON2_MEMORY_COST >= 47104


def test_logs_nao_incluem_senhas(conta):
    banco, arquivo = conta
    auth.autenticar_com_status(banco, "alice", "Senha-Errada-456")
    auth.autenticar_com_status(banco, "alice", "Senha-Correta-123")
    seguranca_log.fechar()
    texto = arquivo.read_text(encoding="utf-8")
    assert "LOGIN_FALHA" in texto and "LOGIN_OK" in texto
    assert "Senha-Correta-123" not in texto
    assert "Senha-Errada-456" not in texto


@pytest.mark.parametrize("xml", [
    '<?xml version="1.0"?><!DOCTYPE nmaprun [<!ENTITY x "boom">]><nmaprun args="&x;"/>',
    '<?xml version="1.0"?><!DOCTYPE nmaprun [<!ENTITY x SYSTEM "file:///etc/passwd">]><nmaprun args="&x;"/>',
])
def test_parser_rejeita_entidades_xml(tmp_path, xml):
    arquivo = tmp_path / "malicioso.xml"
    arquivo.write_text(xml, encoding="utf-8")
    with pytest.raises(varredura.ErroNmap):
        varredura.ler_xml(arquivo)


def test_parser_aceita_doctype_padrao_do_nmap(tmp_path):
    xml = '<?xml version="1.0"?><!DOCTYPE nmaprun><nmaprun><host><status state="up"/></host></nmaprun>'
    arquivo = tmp_path / "nmap.xml"
    arquivo.write_text(xml, encoding="utf-8")
    assert varredura.ler_xml(arquivo).hosts_ativos == 1


def test_script_de_testes_nao_tem_senha_padrao_fixa():
    status, evidencia = auditoria_app.verificar_senha_fixa()
    assert status == "CORRIGIDO", evidencia


def test_lock_cobre_dependencias_diretas():
    status, evidencia = auditoria_app.verificar_lock()
    assert status == "CORRIGIDO", evidencia


def test_excecoes_nao_exibem_stack_trace_em_eof():
    proc = subprocess.run(
        [sys.executable, str(auditoria_app.RAIZ / "app.py")],
        input="", capture_output=True, text=True, timeout=30,
        cwd=auditoria_app.RAIZ,
    )
    assert "Traceback" not in proc.stderr
    assert proc.returncode == 0


def test_catalogo_mapeia_xxe_para_owasp_a05():
    achado = next(x for x in auditoria_app.ACHADOS if x["id"] == "ACH-04")
    assert achado["owasp"].startswith("A05")


def test_matriz_contem_achado_risco_referencia_e_reteste():
    antes = {"resultados": [{**x, "status": "ABERTO"} for x in auditoria_app.ACHADOS]}
    depois = {"resultados": [{**x, "status": "CORRIGIDO"} for x in auditoria_app.ACHADOS]}
    matriz = auditoria_app.matriz_markdown(antes, depois)
    assert "ACH-01" in matriz and "OWASP" in matriz and "ABERTO" in matriz and "CORRIGIDO" in matriz
