from Crypto.Random import get_random_bytes
from src.aes import cifrar_ecb

class ECBService:
    """
    Serviço vulnerável que usa AES-ECB para cifrar a
    concatenação de uma entrada controlada com um 
    segredo interno.

    Permite que o atacante escolha parte da mensagem 
    original que será cifrada junto com o segredo.   
    """

    def __init__(self):
        self.chave = get_random_bytes(16)

        # Segredo que o atacante tentará recuperar
        self.segredo = b"senha_admin=admin123456"

    def cifrar(self, entrada: bytes) -> bytes:
        mensagem = entrada + self.segredo

        return cifrar_ecb(mensagem, self.chave)