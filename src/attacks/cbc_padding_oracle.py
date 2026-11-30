from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

def recupera_ultimo_byte(servico, bloco_cifrado: bytes, bloco_anterior_original: bytes) -> int:
    """
    Recupera último byte de um bloco da mensagem original.
    
    Testa diferentes valores no último byte de um IV alterado até encontrar
    um padding válido.

    Retorna o byte original recuperado.
    """

    if len(bloco_cifrado) != AES.block_size:
        raise ValueError("O bloco cifrado deve ter 16 bytes.")

    if len(bloco_anterior_original) != AES.block_size:
        raise ValueError("O bloco anterior deve ter 16 bytes.")

    # Guarda um IV (ou bloco anterior) "falso" zerado. Esse bloco será 
    # utilizado para a decifragem do padding válido byte a byte
    iv_falso = bytearray(AES.block_size)

    # Testa todos os valores possíveis de um byte para o último
    # byte do bloco zerado
    for teste in range(256):
        iv_falso[-1] = teste

        # Consulta o serviço utilizando o bloco "falso"
        # Verifica se o padding do bloco cifrado fica válido
        # utilizando o bloco "falso"
        padding_valido = servico.verificar_padding(bytes(iv_falso), bloco_cifrado)

        if not padding_valido:
            continue

        # Confirma se encontrou o padding válido 0x01, e não um falso positivo
        iv_confirmacao = bytearray(iv_falso)
        iv_confirmacao[-2] ^= 1

        if not servico.verificar_padding(bytes(iv_confirmacao), bloco_cifrado):
            continue

        # Recupera o byte intermediário do AES.Esse byte é o resultado
        # da decifragem do AES.
        # Com o valor "teste" encontrado. Aplicamos a formula do CBC:
        #       mensagem_original[-1] = D(C_i)[-1] XOR iv_falso[-1]
        #                   0x01      = intermediario XOR teste
        # O byte intermediário é então
        byte_intermediario = teste ^ 0x01

        # Recupera o byte original utilizando o byte intermediario
        # com o bloco anterior original em vez do bloco "falso"
        byte_original = (byte_intermediario ^ bloco_anterior_original[-1])

        return byte_original
    
    raise ValueError("Não foi possível recuperar o último byte.")

def recupera_bloco(servico, bloco_cifrado: bytes, bloco_anterior_original: bytes) -> bytes:
    """
    Recupera os 16 bytes de um bloco da mensagem original.
    """

    tamanho_bloco = AES.block_size

    if len(bloco_cifrado) != AES.block_size:
        raise ValueError("O bloco cifrado deve ter 16 bytes.")
    
    if len(bloco_anterior_original) != AES.block_size:
        raise ValueError("O bloco anterior deve ter 16 bytes.")

    # Armazena os bytes intermediários descobertos
    intermediario = bytearray(tamanho_bloco)

    # Armazena os bytes da mensagem original
    mensagem_recuperada = bytearray(tamanho_bloco)

    # Começa do último byte até o primeiro
    # padding = 1 -> último byte | padding = 16 -> primeiro byte
    for padding in range(1, tamanho_bloco + 1):
        indice = tamanho_bloco - padding

        bloco_falso = bytearray(tamanho_bloco)

        # Ajuste dos bytes descobertos 
        for posicao in range(indice + 1, tamanho_bloco):
            bloco_falso[posicao] = (intermediario[posicao] ^ padding)

        encontrado = False

        # Teste de força bruta de todas as possibilidades para o 
        # byte atual
        for teste in range(256):
            bloco_falso[indice] = teste

            padding_valido = servico.verificar_padding(bytes(bloco_falso), bloco_cifrado)

            if not padding_valido:
                continue

            # Confirma se não foi um falso positivo
            if indice > 0:
                bloco_confimacao = bytearray(bloco_falso)
                bloco_confimacao[indice - 1] ^= 1

                if not servico.verificar_padding(bytes(bloco_confimacao), bloco_cifrado):
                    continue

            # Recupera byte intermediário
            intermediario[indice] = teste ^ padding

            # Recupera byte original
            mensagem_recuperada[indice] = (intermediario[indice] ^ bloco_anterior_original[indice])

            encontrado = True
            break

        if not encontrado:
            raise ValueError(f"Não foi possível recuperar o byte na posição {indice}.")

    return bytes(mensagem_recuperada)

def recupera_mensagem(servico, iv, mensagem_cifrada: bytes) -> bytes:
    """
    Recupera a mensagem completa.
    """

    tamanho_bloco = AES.block_size

    if not mensagem_cifrada or len(mensagem_cifrada) % tamanho_bloco != 0:
        raise ValueError("Mensagem cifrada com tamanho inválido.")
    
    # Armazena os bytes da mensagem original
    mensagem_recuperada = bytearray()

    # Divide texto cifrado em blocos
    blocos = [
        mensagem_cifrada[i:i + tamanho_bloco]
        for i in range(0, len(mensagem_cifrada), tamanho_bloco)
    ]
    

    # Recupera cada bloco de cada vez
    for i, bloco_atual in enumerate(blocos):
        # Para o primeiro bloco usamos o IV
        if i == 0:
            bloco_anterior = iv
        else:
            bloco_anterior = blocos[i - 1]
        
        bloco_recuperado = recupera_bloco(servico, bloco_atual, bloco_anterior)

        mensagem_recuperada.extend(bloco_recuperado)

    # Depois de recuperar todos os blocos, a mensagem_recuperada ainda
    # possui um padding PCKS#7 original. O unpad remove esse padding e
    # revela a mensagem decodificada
    return unpad(bytes(mensagem_recuperada), tamanho_bloco)