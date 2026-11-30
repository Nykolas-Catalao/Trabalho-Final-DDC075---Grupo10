from Crypto.Random import get_random_bytes
from src.aes import cifrar_cbc, decifrar_cbc

class CBCService:
    """
    Simula um serviço vulnerável que armazena dados de um usuário
    e criptografa essas informações.

    O serviço não verifica a integridade do dado criptografado.
    Ele permite que um atacante modifique esse dado criptografado,
    alterando partes do dado original, de forma que a alteração não
    seja detectada. 
    """
    def __init__(self):
        self.chave = get_random_bytes(16)

    def criar_token(self, usuario: str, permissao:str) -> tuple[bytes, bytes]:
        mensagem = f'usuario={usuario}; permissao={permissao}'.encode()

        iv, mensagem_cifrada = cifrar_cbc(mensagem, self.chave)

        return iv, mensagem_cifrada

    def decifrar_token(self, iv: bytes, mensagem_cifrada: bytes) -> str:
        mensagem = decifrar_cbc(mensagem_cifrada, self.chave, iv)

        return mensagem.decode()