"""Registro de eventos de segurança (Entrega 4).

Atende: OWASP ASVS 5.0 16.3.1 (operações de autenticação registradas) e 16.4.1
(codificação para evitar injeção de log); ISO/IEC 27002:2022 8.15.

Regras: nunca registrar senha nem hash; neutralizar quebras de linha e caracteres de
controle no que o usuário digitou; falha ao gravar o log não pode derrubar o login.
O arquivo padrão é logs/seguranca.log (fora do Git); a variável de ambiente
SEGURANCA_LOG_ARQUIVO permite trocar o caminho (usada nos testes e na auditoria).
"""

from __future__ import annotations

import logging
import os
import re
import sys
from logging.handlers import RotatingFileHandler
from pathlib import Path

ARQUIVO_PADRAO = Path(__file__).parent / "logs" / "seguranca.log"
LIMITE_CAMPO = 64
_CONTROLE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")

_logger = logging.getLogger("seguranca")
_logger.setLevel(logging.INFO)
_handler = None
_indisponivel = False
_avisou = False


def _avisar_uma_vez() -> None:
    """Falha de log não derruba a aplicação, mas também não passa em silêncio."""
    global _avisou
    if not _avisou:
        _avisou = True
        print("[AVISO] Não foi possível gravar o log de segurança.", file=sys.stderr)


def limpar(valor) -> str:
    """Escapa barra, aspas e caracteres de controle e limita o tamanho (anti log injection)."""
    texto = str(valor)[:LIMITE_CAMPO].replace("\\", "\\\\").replace('"', '\\"')

    def _escapar(m):
        codigo = ord(m.group())
        return f"\\x{codigo:02x}" if codigo < 256 else f"\\u{codigo:04x}"

    return _CONTROLE.sub(_escapar, texto)


def configurar(caminho=None) -> Path:
    """(Re)configura o arquivo de log. Sem argumento, usa a variável de ambiente ou o padrão."""
    global _handler, _indisponivel
    destino = Path(caminho or os.environ.get("SEGURANCA_LOG_ARQUIVO") or ARQUIVO_PADRAO)
    if _handler is not None:
        _logger.removeHandler(_handler)
        _handler.close()
        _handler = None
    try:
        destino.parent.mkdir(parents=True, exist_ok=True)
        _handler = RotatingFileHandler(destino, maxBytes=1_000_000, backupCount=3, encoding="utf-8")
        _handler.setFormatter(logging.Formatter("%(asctime)s | %(levelname)s | %(message)s",
                                                datefmt="%Y-%m-%dT%H:%M:%S%z"))
        _logger.addHandler(_handler)
        _indisponivel = False
    except OSError:
        _indisponivel = True
    return destino


def fechar() -> None:
    """Fecha o arquivo de log (útil em testes e no Windows, que não apaga arquivos abertos)."""
    global _handler
    if _handler is not None:
        _logger.removeHandler(_handler)
        _handler.close()
        _handler = None


def registrar(evento: str, usuario: str = "-", detalhe: str = "", nivel: int = logging.INFO) -> None:
    """Grava uma linha: evento, usuário (sanitizado) e detalhe curto. Nunca levanta exceção."""
    try:
        if _handler is None and not _indisponivel:
            configurar()
        if _indisponivel:
            _avisar_uma_vez()
            return
        _logger.log(nivel, 'evento=%s usuario="%s" detalhe="%s"', limpar(evento), limpar(usuario), limpar(detalhe))
    except Exception:  # o registro nunca pode derrubar a aplicação
        _avisar_uma_vez()
