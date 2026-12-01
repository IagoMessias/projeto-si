"""Cadastro e autenticação usando Argon2id."""

from __future__ import annotations

import functools
import logging
import time

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

import database
import seguranca_log

# OWASP ASVS 5.0.0: Argon2id com m >= 46 MiB, t = 1 e p = 1.
ARGON2_MEMORY_COST = 47_104  # KiB (46 MiB)
ARGON2_TIME_COST = 1
ARGON2_PARALLELISM = 1
ARGON2_SALT_LENGTH = 16
ARGON2_HASH_LENGTH = 32

TAMANHO_MINIMO_SENHA = 8
TAMANHO_MINIMO_USUARIO = 3
TAMANHO_MAXIMO_USUARIO = 32

# Controle de força bruta (ASVS 6.3.1): bloqueio temporário, não permanente, para não
# virar negação de serviço contra o dono da conta.
MAX_FALHAS_LOGIN = 5
BLOQUEIO_SEGUNDOS = 300       # 5 minutos
JANELA_FALHAS_SEGUNDOS = 900  # falhas com mais de 15 min deixam de contar

STATUS_OK = "ok"
STATUS_INVALIDO = "invalido"
STATUS_BLOQUEADO = "bloqueado"

_HASHER = PasswordHasher(
    time_cost=ARGON2_TIME_COST,
    memory_cost=ARGON2_MEMORY_COST,
    parallelism=ARGON2_PARALLELISM,
    hash_len=ARGON2_HASH_LENGTH,
    salt_len=ARGON2_SALT_LENGTH,
    type=Type.ID,
)


class DadosCadastroInvalidos(ValueError):
    """Dados de cadastro não atendem às validações da aplicação."""


def gerar_hash_senha(senha: str) -> str:
    """Gera um hash Argon2id com salt aleatório criado pela biblioteca."""
    if not isinstance(senha, str):
        raise TypeError("A senha deve ser texto.")
    if len(senha) < TAMANHO_MINIMO_SENHA:
        raise DadosCadastroInvalidos(
            f"A senha deve ter pelo menos {TAMANHO_MINIMO_SENHA} caracteres."
        )
    return _HASHER.hash(senha)


def verificar_senha(senha: str, senha_hash: str) -> bool:
    """Usa a comparação de verificação implementada pela biblioteca Argon2."""
    if not isinstance(senha, str) or not isinstance(senha_hash, str):
        return False
    try:
        return _HASHER.verify(senha_hash, senha)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def cadastrar_usuario(caminho_db: str, usuario: str, senha: str) -> None:
    """Valida, calcula o hash e grava a conta no SQLite (e registra o evento no log)."""
    nome = usuario.strip() if isinstance(usuario, str) else "-"
    try:
        _cadastrar(caminho_db, usuario, senha)
    except DadosCadastroInvalidos:
        seguranca_log.registrar("CADASTRO_FALHA", nome, "dados invalidos", logging.WARNING)
        raise
    except database.UsuarioJaExisteError:
        seguranca_log.registrar("CADASTRO_FALHA", nome, "usuario ja existe", logging.WARNING)
        raise
    seguranca_log.registrar("CADASTRO_OK", nome)


def _cadastrar(caminho_db: str, usuario: str, senha: str) -> None:
    if not isinstance(usuario, str):
        raise DadosCadastroInvalidos("O usuário deve ser texto.")
    usuario = usuario.strip()
    if not TAMANHO_MINIMO_USUARIO <= len(usuario) <= TAMANHO_MAXIMO_USUARIO:
        raise DadosCadastroInvalidos(
            f"O usuário deve ter entre {TAMANHO_MINIMO_USUARIO} e "
            f"{TAMANHO_MAXIMO_USUARIO} caracteres."
        )
    if any(caractere.isspace() for caractere in usuario):
        raise DadosCadastroInvalidos("O usuário não pode conter espaços.")

    senha_hash = gerar_hash_senha(senha)
    database.inicializar_banco(caminho_db)
    database.inserir_usuario(caminho_db, usuario, senha_hash)


@functools.lru_cache(maxsize=1)
def _hash_ficticio() -> str:
    """Hash Argon2id com os mesmos parâmetros, usado quando o usuário não existe (ASVS 6.3.8)."""
    return _HASHER.hash("senha-ficticia-sem-uso-real")


# Pré-calcula o hash fictício para equalizar o primeiro login de usuário inexistente.
_hash_ficticio()


def _chave_tentativas(usuario: str) -> str:
    return usuario.strip().lower()[:64]


def autenticar_com_status(caminho_db: str, usuario: str, senha: str, agora: float | None = None) -> str:
    """Retorna STATUS_OK, STATUS_INVALIDO ou STATUS_BLOQUEADO.

    * Sem usuário existente, ainda assim verifica contra um hash fictício: o tempo de
      resposta fica equivalente e não revela se o nome de usuário existe.
    * Após MAX_FALHAS_LOGIN falhas, bloqueia por BLOQUEIO_SEGUNDOS (por nome normalizado,
      existindo ou não, para a resposta ser a mesma).
    * Todos os resultados são registrados em log, sem senha.
    """
    if not isinstance(usuario, str) or not isinstance(senha, str):
        return STATUS_INVALIDO
    usuario = usuario.strip()
    if not usuario or not senha:
        seguranca_log.registrar("LOGIN_FALHA", usuario or "-", "entrada vazia", logging.WARNING)
        return STATUS_INVALIDO

    agora = time.time() if agora is None else agora
    database.inicializar_banco(caminho_db)
    chave = _chave_tentativas(usuario)

    _, bloqueado_ate = database.obter_estado_login(caminho_db, chave, agora, JANELA_FALHAS_SEGUNDOS)
    if bloqueado_ate > agora:
        seguranca_log.registrar("LOGIN_BLOQUEADO", usuario, "tentativa durante o bloqueio", logging.WARNING)
        return STATUS_BLOQUEADO

    senha_hash = database.obter_hash_senha(caminho_db, usuario)
    if senha_hash is None:
        verificar_senha(senha, _hash_ficticio())  # custo equivalente ao de um usuário real
        confere = False
    else:
        confere = verificar_senha(senha, senha_hash)

    if confere:
        database.limpar_tentativas_login(caminho_db, chave)
        seguranca_log.registrar("LOGIN_OK", usuario)
        return STATUS_OK

    falhas, bloqueado_ate = database.registrar_falha_login(
        caminho_db, chave, agora, MAX_FALHAS_LOGIN, BLOQUEIO_SEGUNDOS, JANELA_FALHAS_SEGUNDOS
    )
    seguranca_log.registrar("LOGIN_FALHA", usuario, f"falha {falhas} de {MAX_FALHAS_LOGIN}", logging.WARNING)
    if bloqueado_ate:
        seguranca_log.registrar("BLOQUEIO_APLICADO", usuario, f"por {BLOQUEIO_SEGUNDOS} s", logging.WARNING)
    return STATUS_INVALIDO


def autenticar_usuario(caminho_db: str, usuario: str, senha: str) -> bool:
    """Retorna True apenas quando o usuário existe, a senha confere e a conta não está bloqueada."""
    return autenticar_com_status(caminho_db, usuario, senha) == STATUS_OK
