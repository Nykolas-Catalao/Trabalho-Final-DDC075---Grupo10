from src.vulnerable.cbc_padding_oracle_service import PaddingOracleService
from src.attacks.cbc_padding_oracle import recupera_ultimo_byte, recupera_bloco, recupera_mensagem

def test_padding_valido():
    servico = PaddingOracleService()

    mensagem = b"Mensagem de teste para Padding Oracle."

    iv, mensagem_cifrada = servico.criar_token(mensagem)

    padding_valido = servico.verificar_padding(iv, mensagem_cifrada)

    assert padding_valido is True

def test_padding_invalido():
    servico = PaddingOracleService()

    mensagem = b"Mensagem de teste para Padding Oracle."

    iv, mensagem_cifrada = servico.criar_token(mensagem)

    # Adultera o último byte da mensagem cifrada
    mensagem_alterada = bytearray(mensagem_cifrada)
    mensagem_alterada[-1] ^= 1

    padding_valido = servico.verificar_padding(iv, bytes(mensagem_alterada))

    assert padding_valido is False

def test_recupera_ultimo_byte():
    servico = PaddingOracleService()

    mensagem = b"Mensagem secreta para testar o Padding Oracle."

    iv, mensagem_cifrada = servico.criar_token(mensagem)

    # Utilizando o primeiro bloco cifrado
    bloco_cifrado = mensagem_cifrada[:16]

    # Bloco anterior ao primeiro bloco é o IV original
    byte_recuperado = recupera_ultimo_byte(servico, bloco_cifrado,iv)

    byte_original = mensagem[15]

    print("último byte original=", byte_original)
    print("Último byte recuperado=", byte_recuperado)

    assert byte_recuperado == byte_original

def test_recuper_bloco():
    servico = PaddingOracleService()

    mensagem_original = b"Mensagem secreta para testar o Padding Oracle."

    iv, mensagem_cifrada = servico.criar_token(mensagem_original)

    # Utilizando o primeiro bloco cifrado
    primeiro_bloco_cifrado = mensagem_cifrada[:16]

    mensagem_recuperada = recupera_bloco(servico, primeiro_bloco_cifrado,iv)

    # Compara os 16 bytes recuperados com os originais
    print("Bloco original:", mensagem_original[:16])
    print("Bloco recuperado:", mensagem_recuperada)

    assert mensagem_recuperada == mensagem_original[:16]

def test_recupera_mensagem_completa():
    servico = PaddingOracleService()

    mensagem_original = (b"Esta e uma mensagem secreta que possui "
                         b"mais de um bloco para testar o ataque Padding Oracle."
    )

    iv, mensagem_cifrada = servico.criar_token(mensagem_original)

    mensagem_recuperada = recupera_mensagem(servico, iv, mensagem_cifrada)

    print("Mensagem original:", mensagem_original)
    print("Mensagem recuperada:", mensagem_recuperada)

    assert mensagem_recuperada ==  mensagem_original