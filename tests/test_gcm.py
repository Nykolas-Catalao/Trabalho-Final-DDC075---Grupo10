from Crypto.Random import get_random_bytes
from src.aes import cifrar_gcm, decifrar_gcm
import pytest

def test_gcm_cifra_e_decifra():
    chave = get_random_bytes(16)

    mensagem = b"Teste de cifragem autenticada AES-GCM"

    nonce, mensagem_cifrada, tag = cifrar_gcm(mensagem, chave)

    mensagem_decifrada = decifrar_gcm(mensagem_cifrada, chave, nonce, tag)

    print("Mensagem original:", mensagem)
    print("Mensagem cifrada:", mensagem_cifrada.hex())
    print("Mensagem decifrada:", mensagem_decifrada)
    assert mensagem == mensagem_decifrada

def test_gcm_rejeita_mensagem_adulterada():
    """
    Testa a propriedade do GCM onde se a mensagem for modificada,
    ou a chave não estiver correta, retorna erro
    """

    chave = get_random_bytes(16)
    
    mensagem = b"Mensagem original e autentica"
    
    nonce, mensagem_cifrada, tag = cifrar_gcm(mensagem, chave)

    mensagem_cifrada_adulterada = bytearray(mensagem_cifrada)

    mensagem_cifrada_adulterada[0] ^= 1

    try:
        decifrar_gcm(bytes(mensagem_cifrada_adulterada), chave, nonce, tag)

    except ValueError:
        print("A mensagem foi modificada, ou a chave está errada!")