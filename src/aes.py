from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad


# --------------------------------------------------------------------
# CBC
# --------------------------------------------------------------------
def cifrar_cbc(mensagem: bytes, chave: bytes) -> tuple[bytes, bytes]:
    """
    Cifragem da mensagem utilizando AES-CBC
    Retorna Vetor Inicial e o mensagem cifrada
    """

    # Gerando Vetor Inicial
    iv = get_random_bytes(AES.block_size)

    cifra = AES.new(chave, AES.MODE_CBC, iv)

    # Trata mensagem para ficar do tamanho do bloco
    mensagem_preenchida = pad(mensagem, AES.block_size)

    mensagem_cifrada = cifra.encrypt(mensagem_preenchida)

    return iv, mensagem_cifrada

def decifrar_cbc(mensagem_cifrada: bytes, chave: bytes, iv: bytes) -> bytes:
    """Decifra mensagem cifrada utilizando AES-CBC"""

    cifra = AES.new(chave, AES.MODE_CBC,iv)

    mensagem_preenchida = cifra.decrypt(mensagem_cifrada)

    mensagem = unpad(mensagem_preenchida, AES.block_size)

    return mensagem

# --------------------------------------------------------------------
# ECB
# --------------------------------------------------------------------
def cifrar_ecb(mensagem: bytes, chave: bytes) -> bytes:
    """
    Cifragem da mensagem utilizando AES-ECB
    Retorna mensagem cifrada
    """

    cifra = AES.new(chave, AES.MODE_ECB)

    # Trata mensagem para ficar do tamanho do bloco
    mensagem_preenchida = pad(mensagem, AES.block_size)

    mensagem_cifrada = cifra.encrypt(mensagem_preenchida)

    return mensagem_cifrada

def decifrar_ecb(mensagem_cifrada: bytes, chave: bytes) -> bytes:
    """Decifra mensagem cifrada utilizando AES-ECB"""

    cifra = AES.new(chave, AES.MODE_ECB)

    mensagem_preenchida = cifra.decrypt(mensagem_cifrada)

    mensagem = unpad(mensagem_preenchida, AES.block_size)

    return mensagem

# --------------------------------------------------------------------
# GCM
# --------------------------------------------------------------------
def cifrar_gcm(mensagem: bytes, chave: bytes) -> bytes:
    """
    Cifragem da mensagem utilizando AES-GCM
    Retorna nonce, mensagem cifrada e o tag (código de autenticação)
    """

    nonce = get_random_bytes(12)

    cifra = AES.new(chave, AES.MODE_GCM, nonce=nonce)

    mensagem_cifrada, tag = cifra.encrypt_and_digest(mensagem)

    return nonce, mensagem_cifrada, tag

def decifrar_gcm(mensagem_cifrada: bytes, chave: bytes, nonce: bytes, tag: bytes) -> bytes:
    """
    Decifra mensagem cifrada utilizando AES-ECB
    e verifica a autenticidade
    """

    cifra = AES.new(chave, AES.MODE_GCM, nonce=nonce)

    # Verifica a tag antes de retornar a mensagem decifrada
    mensagem = cifra.decrypt_and_verify(mensagem_cifrada, tag)

    return mensagem
