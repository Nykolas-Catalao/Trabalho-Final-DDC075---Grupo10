from src.vulnerable.cbc_service import CBCService

def test_criar_e_decifrar_token():
    servico = CBCService()

    iv, mensagem_cifrada = servico.criar_token("Nykolas","Guest")
    mensagem_decifrada = servico.decifrar_token(iv, mensagem_cifrada)

    print("Mensagem original: usuario=Nykolas; permissao=Guest")
    print("Mensagem decifrada: ", mensagem_decifrada)

    assert mensagem_decifrada == "usuario=Nykolas; permissao=Guest"