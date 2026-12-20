"""
Exemplo educacional de controles defensivos para formulários de autenticação.

Ilustra medidas discutidas no desafio de Cibersegurança (DIO) para mitigar:
- Força bruta tradicional (muitas tentativas em uma mesma conta)
- Password spraying (poucas tentativas distribuídas em várias contas)
- Enumeração de usuários via mensagens de erro distintas
- Senhas fracas ou previsíveis
"""

from collections import defaultdict, deque
from dataclasses import dataclass
import hashlib
import hmac
import secrets
import time
from typing import Deque, Dict, Tuple


COMMON_WEAK_PASSWORDS = {
    "123456",
    "12345678",
    "password",
    "qwerty",
    "admin",
    "welcome123",
    "msfadmin",
}


@dataclass
class AuthConfig:
    max_attempts_per_user: int = 5
    max_attempts_per_ip: int = 12
    window_seconds: int = 300
    lockout_seconds: int = 600


class SecureAuthService:
    """Serviço demonstrativo com proteção contra tentativas automatizadas."""

    def __init__(self, config: AuthConfig | None = None) -> None:
        self.config = config or AuthConfig()
        # Armazena (salt, hash_dk) por usuário — nunca senhas em texto claro
        self._users: Dict[str, Tuple[bytes, bytes]] = {}
        self._user_failures: Dict[str, Deque[float]] = defaultdict(deque)
        self._ip_failures: Dict[str, Deque[float]] = defaultdict(deque)
        self._locked_until: Dict[str, float] = {}

    @staticmethod
    def validate_password_strength(password: str) -> Tuple[bool, str]:
        """Aplica política mínima de complexidade e bloqueia senhas triviais."""
        if len(password) < 12:
            return False, "A senha deve ter pelo menos 12 caracteres."
        if password.lower() in COMMON_WEAK_PASSWORDS:
            return False, "A senha escolhida consta em listas de senhas fracas."
        has_upper = any(c.isupper() for c in password)
        has_lower = any(c.islower() for c in password)
        has_digit = any(c.isdigit() for c in password)
        has_symbol = any(not c.isalnum() for c in password)
        if not (has_upper and has_lower and has_digit and has_symbol):
            return (
                False,
                "Use letras maiúsculas, minúsculas, números e símbolos.",
            )
        return True, "OK"

    @staticmethod
    def _hash_password(password: str, salt: bytes) -> bytes:
        return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 200_000)

    def register_user(self, username: str, password: str) -> None:
        ok, reason = self.validate_password_strength(password)
        if not ok:
            raise ValueError(reason)
        salt = secrets.token_bytes(16)
        digest = self._hash_password(password, salt)
        self._users[username] = (salt, digest)

    def _prune_old_events(self, events: Deque[float], now: float) -> None:
        cutoff = now - self.config.window_seconds
        while events and events[0] < cutoff:
            events.popleft()

    def authenticate(self, username: str, password: str, client_ip: str) -> Tuple[bool, str]:
        """
        Valida credenciais com rate limiting por usuário e por IP.
        Sempre retorna mensagem genérica em caso de falha para evitar enumeração.
        """
        now = time.monotonic()

        # 1. Proteção contra Password Spraying (limite por IP de origem)
        ip_events = self._ip_failures[client_ip]
        self._prune_old_events(ip_events, now)
        if len(ip_events) >= self.config.max_attempts_per_ip:
            return False, "Muitas tentativas recentes. Tente novamente mais tarde."

        # 2. Proteção contra Força Bruta em conta específica (lockout temporário)
        if self._locked_until.get(username, 0) > now:
            return False, "Credenciais inválidas ou acesso temporariamente bloqueado."

        # 3. Verificação em tempo constante (evita vazamento de existência de conta)
        record = self._users.get(username)
        if record is None:
            # Executa derivação dummy para manter tempo de resposta semelhante
            self._hash_password(password, b"0" * 16)
            valid = False
        else:
            salt, expected_digest = record
            candidate_digest = self._hash_password(password, salt)
            valid = hmac.compare_digest(candidate_digest, expected_digest)

        if not valid:
            ip_events.append(now)
            user_events = self._user_failures[username]
            self._prune_old_events(user_events, now)
            user_events.append(now)

            if len(user_events) >= self.config.max_attempts_per_user:
                self._locked_until[username] = now + self.config.lockout_seconds

            # Mensagem propositalmente genérica (não distingue usuário de senha)
            return False, "Credenciais inválidas."

        # Limpa histórico de falhas após sucesso (aqui entraria o desafio de MFA)
        self._user_failures[username].clear()
        return True, "Primeiro fator validado. Prosseguir para verificação MFA."


if __name__ == "__main__":
    service = SecureAuthService(
        AuthConfig(max_attempts_per_user=3, max_attempts_per_ip=5)
    )
    service.register_user("analista_sec", "Ciber#2026!Forte")

    print("1) Tentativa com senha fraca:", service.authenticate("analista_sec", "123456", "192.168.56.101"))
    print("2) Tentativa em conta inexistente:", service.authenticate("usuario_fake", "123456", "192.168.56.101"))
    print("3) Login legítimo:", service.authenticate("analista_sec", "Ciber#2026!Forte", "192.168.56.101"))
