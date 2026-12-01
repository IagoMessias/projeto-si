"""Persistência SQLite para os usuários do projeto."""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator


class UsuarioJaExisteError(Exception):
    """Indica que já existe uma conta com o nome informado."""


@contextmanager
def _conexao(caminho_db: str | Path) -> Iterator[sqlite3.Connection]:
    caminho = Path(caminho_db)
    caminho.parent.mkdir(parents=True, exist_ok=True)
    conexao = sqlite3.connect(caminho)
    try:
        yield conexao
        conexao.commit()
    except Exception:
        conexao.rollback()
        raise
    finally:
        conexao.close()


def inicializar_banco(caminho_db: str | Path) -> None:
    """Cria a tabela de usuários, caso ainda não exista."""
    with _conexao(caminho_db) as conexao:
        conexao.execute(
            """
            CREATE TABLE IF NOT EXISTS usuarios (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                usuario TEXT NOT NULL UNIQUE COLLATE NOCASE,
                senha_hash TEXT NOT NULL,
                criado_em TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        conexao.execute(
            """
            CREATE TABLE IF NOT EXISTS tentativas_login (
                chave TEXT PRIMARY KEY,
                falhas INTEGER NOT NULL,
                bloqueado_ate REAL NOT NULL DEFAULT 0,
                ultima_falha REAL NOT NULL
            )
            """
        )


def inserir_usuario(caminho_db: str | Path, usuario: str, senha_hash: str) -> None:
    """Armazena o nome e o hash codificado; nunca recebe a senha original."""
    try:
        with _conexao(caminho_db) as conexao:
            conexao.execute(
                "INSERT INTO usuarios (usuario, senha_hash) VALUES (?, ?)",
                (usuario, senha_hash),
            )
    except sqlite3.IntegrityError as erro:
        raise UsuarioJaExisteError("Já existe uma conta com esse usuário.") from erro


def obter_hash_senha(caminho_db: str | Path, usuario: str) -> str | None:
    """Retorna o hash armazenado, ou None quando o usuário não existe."""
    with _conexao(caminho_db) as conexao:
        linha = conexao.execute(
            "SELECT senha_hash FROM usuarios WHERE usuario = ?",
            (usuario,),
        ).fetchone()
    return linha[0] if linha else None


def contar_usuarios(caminho_db: str | Path) -> int:
    """Retorna a quantidade de contas cadastradas (útil para testes)."""
    with _conexao(caminho_db) as conexao:
        linha = conexao.execute("SELECT COUNT(*) FROM usuarios").fetchone()
    return int(linha[0])


# --- Controle de tentativas de login (Entrega 4: ASVS 6.3.1 / ISO 27002 8.5) -----
RETENCAO_SEGUNDOS = 86_400  # remove registros de tentativas com mais de 24 h


def obter_estado_login(caminho_db: str | Path, chave: str, agora: float, janela: float) -> tuple[int, float]:
    """Retorna (falhas, bloqueado_ate). Falhas antigas (fora da janela) contam como zero."""
    with _conexao(caminho_db) as conexao:
        linha = conexao.execute(
            "SELECT falhas, bloqueado_ate, ultima_falha FROM tentativas_login WHERE chave = ?",
            (chave,),
        ).fetchone()
    if not linha:
        return 0, 0.0
    falhas, bloqueado_ate, ultima_falha = linha
    if bloqueado_ate <= agora and agora - ultima_falha > janela:
        return 0, 0.0
    return int(falhas), float(bloqueado_ate)


def registrar_falha_login(
    caminho_db: str | Path, chave: str, agora: float, max_falhas: int, bloqueio: float, janela: float
) -> tuple[int, float]:
    """Soma uma falha em transação exclusiva para não perder incrementos concorrentes."""
    with _conexao(caminho_db) as conexao:
        # BEGIN IMMEDIATE serializa as atualizações de tentativas entre processos SQLite.
        conexao.execute("BEGIN IMMEDIATE")
        linha = conexao.execute(
            "SELECT falhas, bloqueado_ate, ultima_falha FROM tentativas_login WHERE chave = ?",
            (chave,),
        ).fetchone()
        if linha:
            falhas, bloqueado_ate, ultima_falha = linha
            falhas, bloqueado_ate = int(falhas), float(bloqueado_ate)
            if bloqueado_ate > agora:
                # Outro processo pode ter aplicado o bloqueio depois da consulta inicial.
                return falhas, bloqueado_ate
            if bloqueado_ate and bloqueado_ate <= agora:
                falhas, bloqueado_ate = 0, 0.0
            elif agora - float(ultima_falha) > janela:
                falhas, bloqueado_ate = 0, 0.0
        else:
            falhas, bloqueado_ate = 0, 0.0

        falhas += 1
        bloqueado_ate = agora + bloqueio if falhas >= max_falhas else 0.0
        conexao.execute(
            """
            INSERT INTO tentativas_login (chave, falhas, bloqueado_ate, ultima_falha)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(chave) DO UPDATE SET
                falhas = excluded.falhas,
                bloqueado_ate = excluded.bloqueado_ate,
                ultima_falha = excluded.ultima_falha
            """,
            (chave, falhas, bloqueado_ate, agora),
        )
        conexao.execute(
            "DELETE FROM tentativas_login WHERE ultima_falha < ? AND bloqueado_ate < ?",
            (agora - RETENCAO_SEGUNDOS, agora),
        )
    return falhas, bloqueado_ate


def limpar_tentativas_login(caminho_db: str | Path, chave: str) -> None:
    """Zera o contador depois de um login bem-sucedido."""
    with _conexao(caminho_db) as conexao:
        conexao.execute("DELETE FROM tentativas_login WHERE chave = ?", (chave,))
