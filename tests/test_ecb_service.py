from src.vulnerable.ecb_service import ECBService

def test_blocos_iguais_geram_cifras_iguais():
    servico = ECBService()

    entrada = b"A" * 32

    mensagem_cifrada = servico.cifrar(entrada)

    # Separa mensagem cifrada em blocos de 16 bytes
    blocos =[
        mensagem_cifrada[i:i + 16]
        for i in range(0, len(mensagem_cifrada), 16)
    ]

    # Os dois blocos devem ser iguais, pois possuem
    # os mesmos 16 caracteres "A"
    print("Primeiro bloco", blocos[0].hex())
    print("Segundo bloco", blocos[1].hex())
    assert blocos[0] == blocos[1]