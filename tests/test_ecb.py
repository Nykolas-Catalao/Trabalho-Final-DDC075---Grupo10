from Crypto.Random import get_random_bytes
from src.aes import cifrar_ecb, decifrar_ecb

def test_ecb_cifra_e_decifra():
    chave = get_random_bytes(16)

    mensagem = b"Teste de cifragem do AES-ECB"

    mensagem_cifrada = cifrar_ecb(mensagem, chave)

    mensagem_decifrada = decifrar_ecb(mensagem_cifrada, chave)

    print("Mensagem original:", mensagem)
    print("Mensagem cifrada:", mensagem_cifrada.hex())
    print("Mensagem decifrada:", mensagem_decifrada)
    assert mensagem == mensagem_decifrada

def test_ecb_blocos_iguais_geram_mesmo_texto_cifrado():
    """
    Testa a propriedade do ECB onde blocos de mensagems iguais
    geram o mesmo texto cifrado, visto que os blocos são cifrados
    isoladamente pela mesma chave
    """
    chave = get_random_bytes(16)

    mensagem = b"A" * 16 + b"A" * 16

    mensagem_cifrada = cifrar_ecb(mensagem, chave)

    primeiro_bloco = mensagem_cifrada[:16]
    segundo_bloco = mensagem_cifrada[16:32]

    print("Mensagem original:", mensagem)
    print("Primeiro bloco:", primeiro_bloco.hex())
    print("Segundo bloco:", segundo_bloco.hex())
    assert primeiro_bloco == segundo_bloco