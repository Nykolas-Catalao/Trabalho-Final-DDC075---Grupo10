from Crypto.Random import get_random_bytes
from src.aes import cifrar_gcm, decifrar_gcm

class GCMService:
    """
    Serviço seguro que utiliza AES-GCM para criptografar e autenticar mensagens.

    A autenticação permite identificar alterações no mensagem cifrada antes de aceitar
    a mensagem descriptografada.
    """

    def __init__(self):
        self.chave = get_random_bytes(16)

    def criar_token(self, mensagem: bytes) -> tuple[bytes, bytes, bytes]:
        return cifrar_gcm(mensagem, self.chave)

    def verificar_token(self, nonce: bytes, mensagem_cifrada: bytes, tag: bytes) -> bytes:
        # Verifica a autenticidade antes de entregar o conteúdo descriptografado
        return decifrar_gcm(mensagem_cifrada, self.chave, nonce, tag)