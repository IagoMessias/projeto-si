"""Isola o log de segurança durante os testes (não suja logs/seguranca.log)."""

import os

import pytest


@pytest.fixture(scope="session", autouse=True)
def _log_de_teste(tmp_path_factory):
    os.environ["SEGURANCA_LOG_ARQUIVO"] = str(tmp_path_factory.mktemp("logs") / "seguranca.log")
    yield
    try:
        import seguranca_log
        seguranca_log.fechar()
    except ImportError:
        pass
