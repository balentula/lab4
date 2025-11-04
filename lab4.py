from Crypto.Cipher import DES, DES3, AES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad

def ajustar_clave(clave, size):
    clave = clave.encode('utf-8')
    if len(clave) < size:
        clave += get_random_bytes(size - len(clave))
    elif len(clave) > size:
        clave = clave[:size]
    return clave

def cifradoDES(clave, vector, texto):
    cipher = DES.new(clave, DES.MODE_CBC, vector)
    texto_bytes = texto.encode('utf-8')
    cifrado = cipher.encrypt(pad(texto_bytes, DES.block_size))
    print(cifrado.hex())
    return cifrado

def cifradoDES3(clave, vector, texto):
    cipher = DES3.new(clave, DES3.MODE_CBC, vector)
    texto_bytes = texto.encode('utf-8')
    cifrado = cipher.encrypt(pad(texto_bytes, DES3.block_size))
    print(cifrado.hex())
    return cifrado

def cifradoAES(clave, vector, texto):
    cipher = AES.new(clave, AES.MODE_CBC, vector)
    texto_bytes = texto.encode('utf-8')
    cifrado = cipher.encrypt(pad(texto_bytes, AES.block_size))
    print(cifrado.hex())
    return cifrado

def descifradoDES(clave, vector, texto):
    cipher = DES.new(clave, DES.MODE_CBC, vector)
    texto_bytes = bytes.fromhex(texto)
    descifrado = unpad(cipher.decrypt(texto_bytes), DES.block_size)
    return descifrado.decode('utf-8')

def descifradoDES3(clave, vector, texto):
    cipher = DES3.new(clave, DES3.MODE_CBC, vector)
    texto_bytes = bytes.fromhex(texto)
    descifrado = unpad(cipher.decrypt(texto_bytes), DES3.block_size)
    return descifrado.decode('utf-8')

def descifradoAES(clave, vector, texto):
    cipher = AES.new(clave, AES.MODE_CBC, vector)
    texto_bytes = bytes.fromhex(texto)
    descifrado = unpad(cipher.decrypt(texto_bytes), AES.block_size)
    return descifrado.decode('utf-8')

def main():

    clave = input("Ingrese la clave: ")
    vector = input("Ingrese el Vector de Inicialización: ")
    texto = input("Ingrese el texto a cifrar o descifrar: ")

    print("\n¿Qué algoritmo desea utilizar?\n")
    print("1. Algoritmo DES.")
    print("2. Algoritmo DES3.")
    print("3. Algoritmo AES.")
    algoritmo = input("Seleccione una opción: ")

    if algoritmo == "1":
        clave = ajustar_clave(clave, 8)
        print(clave.hex())
        vector = ajustar_clave(vector, 8)
        print(vector.hex())
        cifrado = cifradoDES(clave, vector, texto)
        print("Cifrado de algoritmo DES: ", cifrado.hex())
        print("Descifrado de algoritmo DES: ", descifradoDES(clave, vector, cifrado.hex()))
    elif algoritmo == "2":
        clave = ajustar_clave(clave, 24)
        print(clave.hex())
        vector = ajustar_clave(vector, 8)
        print(vector.hex())
        cifrado = cifradoDES3(clave, vector, texto)
        print("Cifrado de algoritmo DES3: ", cifrado.hex())
        print("Descifrado de algoritmo DES3: ", descifradoDES3(clave, vector, cifrado.hex()))
    elif algoritmo == "3":
        clave = ajustar_clave(clave, 32)
        print(clave.hex())
        vector = ajustar_clave(vector, 16)
        print(vector.hex())
        cifrado = cifradoAES(clave, vector, texto)
        print("Cifrado de algoritmo AES: ", cifrado.hex())
        print("Descifrado de algoritmo AES: ", descifradoAES(clave, vector, cifrado.hex()))
    else:
        print("Opción no válida.")
if __name__ == "__main__":
    main()
