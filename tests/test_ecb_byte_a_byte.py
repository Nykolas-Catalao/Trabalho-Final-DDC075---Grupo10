from src.vulnerable.ecb_service import ECBService
from src.attacks.ecb_byte_a_byte import descobrir_tamanho_bloco, descobrir_modo_ecb, descobrir_tamanho_segredo, recuperar_primeiro_byte, recuperar_segredo

def test_descobrir_tamanho_bloco():
    servico = ECBService()

    tamanho = descobrir_tamanho_bloco(servico)

    print("Tamanho do bloco encontrado:", tamanho)

    assert tamanho == 16

def test_descobrir_modo_ecb():
    servico = ECBService()

    tamanho_bloco = descobrir_tamanho_bloco(servico)

    resultado = descobrir_modo_ecb(servico, tamanho_bloco)

    print("Modo ECB detectado:", resultado)

    assert resultado is True

def test_descobrir_tamanho_segredo():
    servico = ECBService()

    tamanho_bloco = descobrir_tamanho_bloco(servico)

    tamanho_segredo = descobrir_tamanho_segredo(servico, tamanho_bloco)

    print("Tamanho do segredo encontrado:", tamanho_segredo)

    assert tamanho_segredo == len(servico.segredo)

def test_recuperar_primeiro_byte():
    servico = ECBService()

    tamanho_bloco = descobrir_tamanho_bloco(servico)

    byte_recuperado = recuperar_primeiro_byte(servico, tamanho_bloco)

    print("Primeiro byte recuperado:", bytes([byte_recuperado]))

    assert bytes([byte_recuperado]) == bytes([servico.segredo[0]])

def test_recuperar_segredo_completo():
    servico = ECBService()

    tamanho_bloco = descobrir_tamanho_bloco(servico)

    tamanho_segredo = descobrir_tamanho_segredo(servico, tamanho_bloco)

    segredo_recuperado = recuperar_segredo(servico, tamanho_bloco, tamanho_segredo)

    print("Segredo recuperado:", segredo_recuperado.decode())

    assert segredo_recuperado == servico.segredo