from Crypto.Random import get_random_bytes
from src.aes import cifrar_cbc, decifrar_cbc

class PaddingOracleService:
    """
    Simula um serviço vulnerável que permite criptografar mensagens
    e verificar o padding de mensagens cifradas recebidas.

    O serviço revela se o padding PKCS#7 é válido ou não, fornecendo
    informações o que torna possível um atacante recuperar a mensagem 
    original. 
    """
    def __init__(self):
        self.chave = get_random_bytes(16)

    def criar_token(self, mensagem: bytes) -> tuple[bytes, bytes]:
        return cifrar_cbc(mensagem, self.chave)

    def verificar_padding(self, iv: bytes, mensagem_cifrada: bytes) -> bool:
        try:
            mensagem = decifrar_cbc(mensagem_cifrada, self.chave, iv)
            return True
        except ValueError:
            return False