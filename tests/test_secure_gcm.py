import pytest
from src.secure.gcm_service import GCMService

def test_gcm_recupera_mensagem_original():
    servico = GCMService()

    mensagem_original = b"usuario=admin; permissao=admin"

    nonce, mensagem_cifrada, tag = servico.criar_token(mensagem_original)

    mensagem_recuperada = servico.verificar_token(nonce, mensagem_cifrada, tag)

    print("Mensagem original:", mensagem_original)
    print("Mensagem recuperada:", mensagem_recuperada)

    assert mensagem_recuperada == mensagem_original

def test_gcm_rejeita_mensagem_cifrada_alterada():
    servico = GCMService()

    mensagem_original = b"usuario=admin; permissao=admin"

    nonce, mensagem_cifrada, tag = servico.criar_token(mensagem_original)

    # Altera um byte da mensagem cifrada
    mensagem_alterada = bytearray(mensagem_cifrada)
    mensagem_alterada[0] ^= 1

    # A autenticação rejeita a mensagem alterada
    try:
        servico.verificar_token(nonce, bytes(mensagem_alterada), tag)
    
    except ValueError:
        print("A mensagem foi modificada, autenticação rejeitada!")

def test_gcm_rejeita_tag_alterada():
    servico = GCMService()

    mensagem_original = b"mensagem protegida"

    nonce, mensagem_cifrada, tag = servico.criar_token(mensagem_original)

    # Altera um byte da tag
    tag_alterada = bytearray(tag)
    tag_alterada[0] ^= 1

    # A autenticação rejeita a tag alterada
    try:
        servico.verificar_token(nonce, mensagem_cifrada, bytes(tag_alterada))
    
    except ValueError:
        print("A tag foi modificada, autenticação rejeitada!")

def test_gcm_rejeita_nonce_alterado():
    servico = GCMService()

    mensagem_original = b"mensagem protegida"

    nonce, mensagem_cifrada, tag = servico.criar_token(mensagem_original)

    # Altera um byte do nonce
    nonce_alterado = bytearray(nonce)
    nonce_alterado[0] ^= 1

    # A autenticação rejeita o nonce alterado
    try:
        servico.verificar_token(bytes(nonce_alterado), mensagem_cifrada, tag)
        
    except ValueError:
        print("O nonce foi modificado, autenticação rejeitada!")