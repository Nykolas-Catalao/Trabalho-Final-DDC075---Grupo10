from Crypto.Random import get_random_bytes
from src.aes import cifrar_cbc, decifrar_cbc

def test_cbc_cifra_e_decifra():
    chave = get_random_bytes(16)

    mensagem = b"Teste de cifragem do AES-CBC"

    iv, mensagem_cifrada = cifrar_cbc(mensagem, chave)

    mensagem_decifrada = decifrar_cbc(mensagem_cifrada, chave, iv)

    print("Mensagem original:", mensagem)
    print("Mensagem cifrada:", mensagem_cifrada.hex())
    print("Mensagem decifrada:", mensagem_decifrada)
    assert mensagem == mensagem_decifrada