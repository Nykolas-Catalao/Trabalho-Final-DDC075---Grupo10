def aplicar_bitflip(
        iv: bytes, 
        mensagem_cifrada: bytes, 
        mensagem_original: bytes,
        mudanca_desejada: bytes,
        posicao: int) -> tuple[bytes, bytes]:
    """
    Executa um ataque CBC Bit-Flipping.

    Altera bytes especificos da mensagem original por meio da modificação do IV
    ou do bloco cifrado anterior, sem a chave AES.
    """

    # A mudança desejada deve ser do mesmo tamanho ou menor que o treco original,
    # visto que vamos modificar só alguns bytes específicos e manter o restante intacto.
    if posicao + len(mudanca_desejada) > len(mensagem_original):
        raise ValueError("A alteração ultrapassa o tamanho da mensagem original.")

    # A alteração deve estar restringida a apenas um único bloco de 16 bytes
    if (posicao // 16) != ((posicao + len(mudanca_desejada) - 1) // 16):
        raise ValueError("A alteração deve estar contida dentro de um único bloco.")

    iv_alterado = bytearray(iv)
    mensagem_alterada = bytearray(mensagem_cifrada)

    for i in range(len(mudanca_desejada)):
        indice = posicao + i
        indice_bloco_anterior = indice - 16

        # Calcula a máscara, responsável por alterar o trecho original para o trecho desejado
        diferenca = mensagem_original[indice] ^ mudanca_desejada[i]

        # Se o byte pertence ao primeiro bloco, alteramos o IV. Para os demais
        # blocos, alteramos o bloco cifrado anterior.
        if indice < 16:
            iv_alterado[indice] ^= diferenca
        else:
            mensagem_alterada[indice - 16] ^= diferenca

    return bytes(iv_alterado), bytes(mensagem_alterada)