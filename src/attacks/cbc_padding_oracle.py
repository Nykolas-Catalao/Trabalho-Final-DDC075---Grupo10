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

    # Guarda o IV utilizado nas consultas
    iv_alterado = bytearray(AES.block_size)

    # Testa todos os valores possíveis de um byte
    for teste in range(256):
        iv_alterado[-1] = teste

        # Consulta o serviço utilizando o bloco cifrado
        padding_valido = servico.verificar_padding(bytes(iv_alterado), bloco_cifrado)

        if not padding_valido:
            continue

        # Confirma se encontrou o padding válido 0x01, e não um falso positivo
        iv_confirmacao = bytearray(iv_alterado)
        iv_confirmacao[-2] ^= 1

        if not servico.verificar_padding(bytes(iv_confirmacao), bloco_cifrado):
            continue

        # Recupera o byte intermediário do AES
        byte_intermediario = teste ^ 0x01

        # Recupera o byte original com o bloco anterior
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
    for padding in range(1, tamanho_bloco + 1):
        indice = tamanho_bloco - padding

        bloco_alterado = bytearray(tamanho_bloco)

        # Ajuste dos bytes descobertos 
        for posicao in range(indice + 1, tamanho_bloco):
            bloco_alterado[posicao] = (intermediario[posicao] ^ padding)

        encontrado = False

        # Teste de todas as possibilidades para o byte atual
        for teste in range(256):
            bloco_alterado[indice] = teste

            padding_valido = servico.verificar_padding(bytes(bloco_alterado), bloco_cifrado)

            if not padding_valido:
                continue

            # Confirma se não foi um falso positivo
            if indice > 0:
                bloco_confimacao = bytearray(bloco_alterado)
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

    return unpad(bytes(mensagem_recuperada), tamanho_bloco)