from src.vulnerable.cbc_service import CBCService
from src.attacks.cbc_bitflip import aplicar_bitflip
from src.aes import decifrar_cbc

def test_bitflip_em_mensagem_de_dois_blocos():
    servico = CBCService()

    mensagem_original = b"usuario=Nykolas; permissao=Guest"
    mudanca_desejada = b"Admin"

    # Cria o token AES-CBC
    iv, mensagem_cifrada = servico.criar_token("Nykolas","Guest")

    # Aplica o ataque na mesma posição de "Guest"
    posicao = mensagem_original.index(b"Guest")
    iv_alterado, mensagem_alterada = aplicar_bitflip(iv, mensagem_cifrada, mensagem_original, mudanca_desejada, posicao)

    # Decifra o token alterado
    mensagem_alterada_decifrada = decifrar_cbc(mensagem_alterada, servico.chave, iv_alterado)

    print("Mensagem original: permissao=", mensagem_original[posicao:])
    print("Mensagem alterada: permissao=", mensagem_alterada_decifrada[posicao:])

    assert mensagem_alterada_decifrada[posicao:] == mudanca_desejada


def test_bitflip_em_mensagem_com_mais_de_dois_blocos():
    servico = CBCService()

    # Coloca um nome longo para deslocar a posição desejada para outro bloco
    usuario = "A" * 34
    mensagem_original = f"usuario={usuario}; permissao=Guest".encode()
    mudanca_desejada = b"Admin"

    # Verifica se a mensagem tem mais de dois blocos
    assert len(mensagem_original) > 32

    # Cria o token AES-CBC
    iv, mensagem_cifrada = servico.criar_token(usuario,"Guest")

    # Aplica o ataque na mesma posição de "Guest"
    posicao = mensagem_original.index(b"Guest")
    iv_alterado, mensagem_alterada = aplicar_bitflip(iv, mensagem_cifrada, mensagem_original, mudanca_desejada, posicao)

    # Decifra o token alterado
    # Vamos utilizar o decifrar_cbc direto, pois a alteração do bloco anterior pode gerar
    # bytes corrompidos durante o uso do .decoder()
    mensagem_alterada_decifrada = decifrar_cbc(mensagem_alterada, servico.chave, iv_alterado)

    print("Mensagem original: permissao=", mensagem_original[posicao:])
    print("Mensagem alterada: permissao=", mensagem_alterada_decifrada[posicao:])

    assert mensagem_alterada_decifrada[posicao:] == mudanca_desejada